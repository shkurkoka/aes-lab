import argparse
import getpass
import os
import random
import tempfile
from crypto_aes import decrypt_file, inspect_container
from key_manager import KeyManager
from logger_setup import get_logger

logger = get_logger()


def tamper(path: str, target: str = "tag", out_path: str = "") -> str:
    with open(path, "rb") as f:
        data = bytearray(f.read())

    hdr, hdr_len, data_start, tag_len = inspect_container(path)
    total = len(data)
    ct_end = total - tag_len
    if ct_end < data_start:
        raise ValueError("Container too small or corrupted")

    if target == "tag":
        idx = total - 1
    elif target == "ciphertext":
        if ct_end <= data_start:
            raise ValueError("Empty ciphertext — nothing to flip in ciphertext area")
        idx = data_start + (ct_end - data_start) // 2
    elif target == "header":
        idx = 6 + (hdr_len - 6) // 2
    else:
        idx = random.randrange(data_start, total)

    orig_byte = data[idx]
    data[idx] ^= 0xFF
    out = out_path or f"{path}.{target}.tampered"
    with open(out, "wb") as f:
        f.write(data)
    print(
        f"Tampered [{target}] at byte {idx}/{total} "
        f"(0x{orig_byte:02x} -> 0x{data[idx]:02x}) -> {out}"
    )
    return out


def verify_tampered(path: str, mode: str, label: str, password: str, aad: str = "") -> bool:
    km = KeyManager()
    _, enc_key, mac_key = km.derive_keypair(label, password)
    fd, tmp_out = tempfile.mkstemp(prefix=".tamper_check_")
    os.close(fd)
    try:
        aad_b = aad.encode("utf-8") if aad else None
        decrypt_file(mode, path, tmp_out, enc_key, mac_key, aad=aad_b)
        print("UNEXPECTED: Decryption succeeded on tampered file!")
        logger.info("dec", extra={"extra": {"event": "finish", "file": path, "mode": mode.upper(), "tag_valid": True, "tamper_test": True}})
        return False
    except Exception as exc:
        print(f"DETECTED ({type(exc).__name__}): {exc or 'Authentication tag / MAC verification failed'}")
        logger.error("dec", extra={"extra": {"event": "err", "file": path, "mode": mode.upper(), "tag_valid": False, "error": type(exc).__name__, "tamper_test": True}})
        return True
    finally:
        if os.path.exists(tmp_out):
            os.remove(tmp_out)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Tamper demo for AES-Lab containers")
    ap.add_argument("--file", required=True)
    ap.add_argument("--target", choices=["ciphertext", "tag", "header", "random"], default="tag")
    ap.add_argument("--out", default="")
    ap.add_argument("--verify", action="store_true", help="Immediately try to decrypt the tampered file")
    ap.add_argument("--mode", choices=["cbc", "gcm", "ctr"])
    ap.add_argument("--label")
    ap.add_argument("--password")
    ap.add_argument("--aad", default="")
    args = ap.parse_args()

    out = tamper(args.file, args.target, args.out)
    if args.verify:
        if not args.mode or not args.label:
            ap.error("--verify requires --mode and --label")
        pw = args.password if args.password is not None else getpass.getpass("Password: ")
        verify_tampered(out, args.mode, args.label, pw, args.aad)