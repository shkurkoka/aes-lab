import argparse
import csv
import getpass
import os
import time
from typing import List, Optional, Tuple
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from config import AES_KEY_BYTES, CHUNK_SIZE, HMAC_KEY_BYTES, ITERATIONS
from crypto_aes import decrypt_file, encrypt_file
from key_manager import KeyManager


def parse_size(token: str) -> Tuple[str, int]:
    s = token.strip().lower()
    if s.endswith("mb"):
        num = float(s[:-2])
        return f"{num:g}MB", int(num * 1024 * 1024)
    if s.endswith("kb"):
        num = float(s[:-2])
        return f"{num:g}KB", int(num * 1024)
    val = int(s)
    return f"{val / (1024 * 1024):.2f}MB", val


def ensure_input_file(path: str, size_bytes: int) -> None:
    if os.path.exists(path) and os.path.getsize(path) == size_bytes:
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        remaining = size_bytes
        while remaining > 0:
            n = min(CHUNK_SIZE, remaining)
            f.write(os.urandom(n))
            remaining -= n


def run_benchmark(
    sizes: List[str],
    modes: List[str],
    repeat: int = 3,
    label: Optional[str] = None,
    password: Optional[str] = None,
    key_bits: int = 256,
    padding_name: str = "PKCS7",
    keep_files: bool = False,
) -> None:
    if label:
        pw = password if password is not None else getpass.getpass("Password: ")
        km = KeyManager()
        meta, enc_key, mac_key = km.derive_keypair(label, pw, for_encrypt=True)
        kdf_ms = None
        key_desc = f"{meta['label']} ({meta['key_bits']}-bit, {meta['iterations']} iter.)"
    else:
        t_kdf = time.perf_counter()
        salt = os.urandom(16)
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=(key_bits // 8) + HMAC_KEY_BYTES,
            salt=salt,
            iterations=ITERATIONS,
        )
        km_bytes = kdf.derive(b"benchmark-ephemeral-pass")
        kdf_ms = (time.perf_counter() - t_kdf) * 1000
        enc_key = km_bytes[: key_bits // 8]
        mac_key = km_bytes[key_bits // 8 :]
        key_desc = f"ephemeral CSPRNG/PBKDF2 ({key_bits}-bit, {ITERATIONS} iter.)"

    os.makedirs("data", exist_ok=True)
    os.makedirs("outputs", exist_ok=True)

    raw_rows = []
    summary_rows = []

    for token in sizes:
        size_label, size_bytes = parse_size(token)
        src_path = os.path.join("data", f"bench_{size_label}.bin")
        print(f"Preparing {size_label} ({size_bytes} bytes)...")
        ensure_input_file(src_path, size_bytes)

        for mode in modes:
            enc_times, dec_times = [], []
            all_ok = True
            overhead = 0
            for r in range(1, repeat + 1):
                enc_path = os.path.join("outputs", f"bench_{size_label}.{mode}.enc")
                dec_path = os.path.join("outputs", f"bench_{size_label}.{mode}.dec")

                t0 = time.perf_counter()
                encrypt_file(mode, src_path, enc_path, enc_key, mac_key, padding_name=padding_name)
                enc_dt = time.perf_counter() - t0
                overhead = os.path.getsize(enc_path) - size_bytes

                t1 = time.perf_counter()
                try:
                    decrypt_file(mode, enc_path, dec_path, enc_key, mac_key)
                    ok = os.path.getsize(dec_path) == size_bytes
                except Exception:
                    ok = False
                dec_dt = time.perf_counter() - t1

                enc_times.append(enc_dt)
                dec_times.append(dec_dt)
                all_ok = all_ok and ok
                raw_rows.append((size_label, size_bytes, mode.upper(), r, round(enc_dt, 5), round(dec_dt, 5), overhead, ok))

                if not keep_files:
                    for p in (enc_path, dec_path):
                        if os.path.exists(p):
                            os.remove(p)

            avg_enc = sum(enc_times) / len(enc_times)
            avg_dec = sum(dec_times) / len(dec_times)
            size_mb = size_bytes / (1024 * 1024)
            enc_mbps = size_mb / avg_enc if avg_enc > 0 else 0.0
            dec_mbps = size_mb / avg_dec if avg_dec > 0 else 0.0
            summary_rows.append((size_label, mode.upper(), avg_enc, avg_dec, enc_mbps, dec_mbps, overhead, all_ok))

    csv_path = os.path.join("outputs", "bench.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["size_label", "size_bytes", "mode", "run", "enc_sec", "dec_sec", "overhead_bytes", "ok"])
        w.writerows(raw_rows)

    md_lines = [
        "# AES-Lab Benchmark Results",
        "",
        f"- Key: `{key_desc}`",
        f"- Repeats per case: `{repeat}`",
    ]
    if kdf_ms is not None:
        md_lines.append(f"- PBKDF2-HMAC-SHA256 derivation time: **{kdf_ms:.1f} ms**")
    md_lines.extend([
        "",
        "| Size | Mode | Avg Enc (s) | Avg Dec (s) | Enc MB/s | Dec MB/s | Overhead (B) | OK |",
        "|---|---|---:|---:|---:|---:|---:|:--:|",
    ])
    for size_label, mode_u, avg_enc, avg_dec, enc_mbps, dec_mbps, overhead, ok in summary_rows:
        md_lines.append(
            f"| {size_label} | {mode_u} | {avg_enc:.4f} | {avg_dec:.4f} | {enc_mbps:.1f} | {dec_mbps:.1f} | {overhead} | {'OK' if ok else 'FAIL'} |"
        )
    md_path = os.path.join("outputs", "bench.md")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(md_lines) + "\n")

    print("\n" + "\n".join(md_lines))
    print(f"\nSaved -> {csv_path}, {md_path}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Benchmark AES CBC+HMAC, GCM, CTR+HMAC")
    ap.add_argument("--sizes", nargs="+", default=["1MB", "10MB", "100MB"])
    ap.add_argument("--modes", nargs="+", choices=["cbc", "gcm", "ctr"], default=["cbc", "gcm"])
    ap.add_argument("--repeat", type=int, default=3)
    ap.add_argument("--label", help="Optional key label from keystore.json")
    ap.add_argument("--password", help="Password (prompted if --label is used without --password)")
    ap.add_argument("--key-bits", type=int, choices=[128, 192, 256], default=256)
    ap.add_argument("--padding", choices=["PKCS7", "ANSIX923"], default="PKCS7")
    ap.add_argument("--keep-files", action="store_true", help="Keep temporary .enc/.dec files")
    args = ap.parse_args()
    run_benchmark(
        sizes=args.sizes,
        modes=args.modes,
        repeat=args.repeat,
        label=args.label,
        password=args.password,
        key_bits=args.key_bits,
        padding_name=args.padding,
        keep_files=args.keep_files,
    )