import json
import os
import struct
import tempfile
from typing import Optional, Tuple
from cryptography.hazmat.primitives import hashes, hmac as hmac_lib, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from config import (
    CHUNK_SIZE,
    IV_BYTES_CBC,
    MAGIC,
    NONCE_BYTES_CTR,
    NONCE_BYTES_GCM,
    VERSION,
)


SUPPORTED_PADDINGS = ("PKCS7", "ANSIX923")
GCM_TAG_LEN = 16
HMAC_TAG_LEN = 32


def _pack_header(h: dict) -> bytes:
    blob = json.dumps(h, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(blob) > 65535:
        raise ValueError("Header too large")
    return MAGIC + struct.pack(">H", len(blob)) + blob


def _unpack_header(fp) -> Tuple[dict, bytes]:
    magic = fp.read(4)
    if len(magic) != 4 or magic != MAGIC:
        raise ValueError("Bad container magic")
    len_bytes = fp.read(2)
    if len(len_bytes) != 2:
        raise ValueError("Truncated header length")
    (hdrlen,) = struct.unpack(">H", len_bytes)
    raw_json = fp.read(hdrlen)
    if len(raw_json) != hdrlen:
        raise ValueError("Truncated header payload")
    try:
        hdr = json.loads(raw_json.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"Invalid header JSON: {exc}") from exc
    if hdr.get("v") != VERSION:
        raise ValueError(f"Unsupported container version: {hdr.get('v')}")
    return hdr, magic + len_bytes + raw_json


def _get_padding(name: str):
    norm = name.upper()
    if norm == "PKCS7":
        return padding.PKCS7(128)
    if norm == "ANSIX923":
        return padding.ANSIX923(128)
    raise ValueError(f"Unsupported padding scheme: {name}")


def _make_tmp(out_path: str) -> Tuple[int, str]:
    out_dir = os.path.dirname(os.path.abspath(out_path))
    os.makedirs(out_dir, exist_ok=True)
    return tempfile.mkstemp(prefix=".aeslab_", dir=out_dir)


def _cleanup_tmp(tmp_path: str) -> None:
    if tmp_path and os.path.exists(tmp_path):
        try:
            os.remove(tmp_path)
        except OSError:
            pass


def _stream_mac_check(fi, data_start: int, ct_len: int, tag_len: int, mac_obj) -> None:
    fi.seek(data_start)
    remaining = ct_len
    while remaining > 0:
        chunk = fi.read(min(CHUNK_SIZE, remaining))
        if not chunk:
            raise ValueError("Unexpected EOF while verifying MAC")
        mac_obj.update(chunk)
        remaining -= len(chunk)
    tag = fi.read(tag_len)
    if len(tag) != tag_len:
        raise ValueError("Truncated authentication tag")
    mac_obj.verify(tag)


def encrypt_cbc_hmac(
    in_path: str,
    out_path: str,
    enc_key: bytes,
    mac_key: bytes,
    padding_name: str = "PKCS7",
    key_id: Optional[str] = None,
) -> int:
    iv = os.urandom(IV_BYTES_CBC)
    pad_scheme = padding_name.upper()
    padder = _get_padding(pad_scheme).padder()
    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
    enc = cipher.encryptor()
    h = {
        "v": VERSION,
        "mode": "CBC-HMAC",
        "alg": f"AES-{len(enc_key) * 8}-CBC",
        "mac": "HMAC-SHA256",
        "pad": pad_scheme,
        "iv": iv.hex(),
    }
    if key_id:
        h["key_id"] = key_id
    header = _pack_header(h)

    mac = hmac_lib.HMAC(mac_key, hashes.SHA256())
    mac.update(header)
    mac.update(iv)

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(in_path, "rb") as fi, open(out_path, "wb") as fo:
        fo.write(header)
        while True:
            chunk = fi.read(CHUNK_SIZE)
            if not chunk:
                break
            ct = enc.update(padder.update(chunk))
            if ct:
                fo.write(ct)
                mac.update(ct)
        ct = enc.update(padder.finalize()) + enc.finalize()
        if ct:
            fo.write(ct)
            mac.update(ct)
        tag = mac.finalize()
        fo.write(tag)
    return len(tag)


def decrypt_cbc_hmac(
    in_path: str, out_path: str, enc_key: bytes, mac_key: bytes
) -> None:
    tmp_path = ""
    try:
        with open(in_path, "rb") as fi:
            hdr, header_bytes = _unpack_header(fi)
            if hdr.get("mode") != "CBC-HMAC":
                raise ValueError("Wrong container mode (expected CBC-HMAC)")
            iv = bytes.fromhex(hdr["iv"])
            if len(iv) != IV_BYTES_CBC:
                raise ValueError("Invalid IV length")
            data_start = fi.tell()
            file_size = os.fstat(fi.fileno()).st_size
            ct_len = file_size - data_start - HMAC_TAG_LEN
            if ct_len <= 0 or ct_len % 16 != 0:
                raise ValueError("Invalid or truncated CBC ciphertext")

            mac = hmac_lib.HMAC(mac_key, hashes.SHA256())
            mac.update(header_bytes)
            mac.update(iv)
            _stream_mac_check(fi, data_start, ct_len, HMAC_TAG_LEN, mac)

            pad_scheme = hdr.get("pad", "PKCS7")
            unpad = _get_padding(pad_scheme).unpadder()
            dec = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()

            fi.seek(data_start)
            tmp_fd, tmp_path = _make_tmp(out_path)
            with os.fdopen(tmp_fd, "wb") as fo:
                remaining = ct_len
                while remaining > 0:
                    chunk = fi.read(min(CHUNK_SIZE, remaining))
                    if not chunk:
                        raise ValueError("Unexpected EOF while decrypting CBC")
                    remaining -= len(chunk)
                    pt_chunk = unpad.update(dec.update(chunk))
                    if pt_chunk:
                        fo.write(pt_chunk)
                tail = unpad.update(dec.finalize()) + unpad.finalize()
                if tail:
                    fo.write(tail)
        os.replace(tmp_path, out_path)
        tmp_path = ""
    finally:
        _cleanup_tmp(tmp_path)


def encrypt_ctr_hmac(
    in_path: str,
    out_path: str,
    enc_key: bytes,
    mac_key: bytes,
    key_id: Optional[str] = None,
) -> int:
    nonce = os.urandom(NONCE_BYTES_CTR)
    enc = Cipher(algorithms.AES(enc_key), modes.CTR(nonce)).encryptor()
    h = {
        "v": VERSION,
        "mode": "CTR-HMAC",
        "alg": f"AES-{len(enc_key) * 8}-CTR",
        "mac": "HMAC-SHA256",
        "nonce": nonce.hex(),
    }
    if key_id:
        h["key_id"] = key_id
    header = _pack_header(h)

    mac = hmac_lib.HMAC(mac_key, hashes.SHA256())
    mac.update(header)
    mac.update(nonce)

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(in_path, "rb") as fi, open(out_path, "wb") as fo:
        fo.write(header)
        while True:
            chunk = fi.read(CHUNK_SIZE)
            if not chunk:
                break
            ct = enc.update(chunk)
            if ct:
                fo.write(ct)
                mac.update(ct)
        ct = enc.finalize()
        if ct:
            fo.write(ct)
            mac.update(ct)
        tag = mac.finalize()
        fo.write(tag)
    return len(tag)


def decrypt_ctr_hmac(
    in_path: str, out_path: str, enc_key: bytes, mac_key: bytes
) -> None:
    tmp_path = ""
    try:
        with open(in_path, "rb") as fi:
            hdr, header_bytes = _unpack_header(fi)
            if hdr.get("mode") != "CTR-HMAC":
                raise ValueError("Wrong container mode (expected CTR-HMAC)")
            nonce = bytes.fromhex(hdr["nonce"])
            if len(nonce) != NONCE_BYTES_CTR:
                raise ValueError("Invalid CTR nonce length")
            data_start = fi.tell()
            file_size = os.fstat(fi.fileno()).st_size
            ct_len = file_size - data_start - HMAC_TAG_LEN
            if ct_len < 0:
                raise ValueError("Truncated CTR container")

            mac = hmac_lib.HMAC(mac_key, hashes.SHA256())
            mac.update(header_bytes)
            mac.update(nonce)
            _stream_mac_check(fi, data_start, ct_len, HMAC_TAG_LEN, mac)

            dec = Cipher(algorithms.AES(enc_key), modes.CTR(nonce)).decryptor()
            fi.seek(data_start)
            tmp_fd, tmp_path = _make_tmp(out_path)
            with os.fdopen(tmp_fd, "wb") as fo:
                remaining = ct_len
                while remaining > 0:
                    chunk = fi.read(min(CHUNK_SIZE, remaining))
                    if not chunk:
                        raise ValueError("Unexpected EOF while decrypting CTR")
                    remaining -= len(chunk)
                    pt_chunk = dec.update(chunk)
                    if pt_chunk:
                        fo.write(pt_chunk)
                tail = dec.finalize()
                if tail:
                    fo.write(tail)
        os.replace(tmp_path, out_path)
        tmp_path = ""
    finally:
        _cleanup_tmp(tmp_path)


def encrypt_gcm(
    in_path: str,
    out_path: str,
    enc_key: bytes,
    aad: Optional[bytes] = None,
    key_id: Optional[str] = None,
) -> int:
    nonce = os.urandom(NONCE_BYTES_GCM)
    h = {
        "v": VERSION,
        "mode": "GCM",
        "alg": f"AES-{len(enc_key) * 8}-GCM",
        "nonce": nonce.hex(),
        "has_aad": aad is not None,
    }
    if key_id:
        h["key_id"] = key_id
    header = _pack_header(h)

    enc = Cipher(algorithms.AES(enc_key), modes.GCM(nonce)).encryptor()
    # Завжди автентифікуємо заголовок контейнера (+ опціональні зовнішні AAD)
    full_aad = header + (b"|" + aad if aad is not None else b"")
    enc.authenticate_additional_data(full_aad)

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(in_path, "rb") as fi, open(out_path, "wb") as fo:
        fo.write(header)
        while True:
            chunk = fi.read(CHUNK_SIZE)
            if not chunk:
                break
            fo.write(enc.update(chunk))
        fo.write(enc.finalize())
        fo.write(enc.tag)
    return len(enc.tag)


def decrypt_gcm(
    in_path: str,
    out_path: str,
    enc_key: bytes,
    aad: Optional[bytes] = None,
) -> None:
    tmp_path = ""
    try:
        with open(in_path, "rb") as fi:
            hdr, header_bytes = _unpack_header(fi)
            if hdr.get("mode") != "GCM":
                raise ValueError("Wrong container mode (expected GCM)")
            nonce = bytes.fromhex(hdr["nonce"])
            if len(nonce) != NONCE_BYTES_GCM:
                raise ValueError("Invalid GCM nonce length")
            data_start = fi.tell()
            file_size = os.fstat(fi.fileno()).st_size
            ct_len = file_size - data_start - GCM_TAG_LEN
            if ct_len < 0:
                raise ValueError("Truncated GCM container")

            fi.seek(data_start + ct_len)
            tag = fi.read(GCM_TAG_LEN)
            if len(tag) != GCM_TAG_LEN:
                raise ValueError("Truncated GCM tag")

            dec = Cipher(algorithms.AES(enc_key), modes.GCM(nonce, tag)).decryptor()
            full_aad = header_bytes + (b"|" + aad if aad is not None else b"")
            dec.authenticate_additional_data(full_aad)

            fi.seek(data_start)
            tmp_fd, tmp_path = _make_tmp(out_path)
            with os.fdopen(tmp_fd, "wb") as fo:
                remaining = ct_len
                while remaining > 0:
                    chunk = fi.read(min(CHUNK_SIZE, remaining))
                    if not chunk:
                        raise ValueError("Unexpected EOF while decrypting GCM")
                    remaining -= len(chunk)
                    pt_chunk = dec.update(chunk)
                    if pt_chunk:
                        fo.write(pt_chunk)
                tail = dec.finalize()
                if tail:
                    fo.write(tail)
        os.replace(tmp_path, out_path)
        tmp_path = ""
    finally:
        _cleanup_tmp(tmp_path)


def encrypt_file(
    mode: str,
    in_path: str,
    out_path: str,
    enc_key: bytes,
    mac_key: bytes,
    aad: Optional[bytes] = None,
    padding_name: str = "PKCS7",
    key_id: Optional[str] = None,
) -> int:
    m = mode.lower()
    if m == "cbc":
        return encrypt_cbc_hmac(in_path, out_path, enc_key, mac_key, padding_name, key_id)
    if m == "gcm":
        return encrypt_gcm(in_path, out_path, enc_key, aad, key_id)
    if m == "ctr":
        return encrypt_ctr_hmac(in_path, out_path, enc_key, mac_key, key_id)
    raise ValueError(f"Unsupported mode: {mode} (supported: cbc, gcm, ctr)")


def decrypt_file(
    mode: str,
    in_path: str,
    out_path: str,
    enc_key: bytes,
    mac_key: bytes,
    aad: Optional[bytes] = None,
) -> None:
    m = mode.lower()
    if m == "cbc":
        decrypt_cbc_hmac(in_path, out_path, enc_key, mac_key)
    elif m == "gcm":
        decrypt_gcm(in_path, out_path, enc_key, aad)
    elif m == "ctr":
        decrypt_ctr_hmac(in_path, out_path, enc_key, mac_key)
    else:
        raise ValueError(f"Unsupported mode: {mode} (supported: cbc, gcm, ctr)")


def inspect_container(path: str) -> Tuple[dict, int, int, int]:
    """Повертає (header, header_size, data_start, tag_len)."""
    with open(path, "rb") as fi:
        hdr, raw_hdr = _unpack_header(fi)
        data_start = fi.tell()
    mode = hdr.get("mode", "")
    tag_len = GCM_TAG_LEN if mode == "GCM" else HMAC_TAG_LEN
    return hdr, len(raw_hdr), data_start, tag_len