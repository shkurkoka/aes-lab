import argparse
import getpass
import json
import os
import sys
import time
from benchmark import run_benchmark
from crypto_aes import decrypt_file, encrypt_file
from key_manager import KeyManager
from logger_setup import get_logger

logger = get_logger()

MODES = {"cbc": "CBC-HMAC", "gcm": "GCM", "ctr": "CTR-HMAC"}


def _get_password(arg_pw: str | None, prompt: str = "Password: ") -> str:
    return arg_pw if arg_pw is not None else getpass.getpass(prompt)


def cmd_key(args) -> None:
    km = KeyManager()
    if args.action == "new":
        pw = _get_password(args.password)
        key_bytes = args.bits // 8
        meta = km.new_key(args.label, pw, key_bytes=key_bytes, max_uses=args.max_uses)
        logger.info("key_new", extra={"extra": {"event": "finish", "key_id": meta["key_id"], "label": meta["label"], "key_bits": meta["key_bits"]}})
        print("CREATED:", json.dumps(meta, ensure_ascii=False, indent=2))
    elif args.action == "list":
        keys = km.list_keys()
        if not keys:
            print("(keystore is empty)")
        for k in keys:
            print(json.dumps(k, ensure_ascii=False))
    elif args.action == "revoke":
        if not args.id and not args.label:
            raise SystemExit("Provide --id or --label")
        meta = km.revoke_key(key_id=args.id, label=args.label)
        logger.info("key_revoke", extra={"extra": {"event": "finish", "key_id": meta["key_id"], "label": meta["label"]}})
        print("REVOKED:", json.dumps(meta, ensure_ascii=False))
    elif args.action == "rotate":
        old = km.get_meta(label=args.label)
        km.revoke_key(key_id=old["key_id"])
        pw = _get_password(args.password, "New key password: ")
        new_label = args.new_label or f"{args.label}_v{int(time.time())}"
        meta = km.new_key(new_label, pw, key_bytes=old.get("key_bits", 256) // 8)
        logger.info("key_rotate", extra={"extra": {"event": "finish", "old_key_id": old["key_id"], "new_key_id": meta["key_id"]}})
        print(f"ROTATED: {old['key_id']} -> {meta['key_id']} (label: {new_label})")


def cmd_enc(args) -> None:
    pw = _get_password(args.password)
    km = KeyManager()
    meta, enc_key, mac_key = km.derive_keypair(args.label, pw, for_encrypt=True)
    warn = km.check_rotation_warning(meta)
    if warn:
        print("WARNING:", warn)

    in_size = os.path.getsize(args.infile)
    aad = args.aad.encode("utf-8") if args.aad else None
    logger.info("enc", extra={"extra": {"event": "start", "mode": MODES[args.mode], "file": args.infile, "size_bytes": in_size, "key_id": meta["key_id"]}})
    t0 = time.perf_counter()
    try:
        taglen = encrypt_file(
            args.mode,
            args.infile,
            args.outfile,
            enc_key,
            mac_key,
            aad=aad,
            padding_name=args.padding,
            key_id=meta["key_id"],
        )
        dt = time.perf_counter() - t0
        out_size = os.path.getsize(args.outfile)
        km.inc_use(meta["key_id"])
        logger.info("enc", extra={"extra": {"event": "finish", "mode": MODES[args.mode], "file": args.outfile, "size_bytes": in_size, "out_bytes": out_size, "sec": round(dt, 4), "taglen": taglen, "key_id": meta["key_id"]}})
        print(f"Encrypted ({MODES[args.mode]}) in {dt:.3f}s | {in_size} -> {out_size} bytes")
    except Exception as exc:
        dt = time.perf_counter() - t0
        logger.error("enc", extra={"extra": {"event": "err", "mode": MODES[args.mode], "file": args.infile, "sec": round(dt, 4), "error": type(exc).__name__}})
        print(f"ERROR ({type(exc).__name__}): {exc}", file=sys.stderr)
        sys.exit(1)


def cmd_dec(args) -> None:
    pw = _get_password(args.password)
    km = KeyManager()
    meta, enc_key, mac_key = km.derive_keypair(args.label, pw, for_encrypt=False)
    if meta.get("status") != "active":
        print(f"WARNING: decrypting with {meta.get('status')} key '{meta['label']}'")

    in_size = os.path.getsize(args.infile)
    aad = args.aad.encode("utf-8") if args.aad else None
    logger.info("dec", extra={"extra": {"event": "start", "mode": MODES[args.mode], "file": args.infile, "size_bytes": in_size, "key_id": meta["key_id"]}})
    t0 = time.perf_counter()
    try:
        decrypt_file(args.mode, args.infile, args.outfile, enc_key, mac_key, aad=aad)
        dt = time.perf_counter() - t0
        out_size = os.path.getsize(args.outfile)
        logger.info("dec", extra={"extra": {"event": "finish", "mode": MODES[args.mode], "file": args.outfile, "size_bytes": out_size, "sec": round(dt, 4), "tag_valid": True, "key_id": meta["key_id"]}})
        print(f"Decrypted ({MODES[args.mode]}) in {dt:.3f}s | tag/MAC valid")
    except Exception as exc:
        dt = time.perf_counter() - t0
        logger.error("dec", extra={"extra": {"event": "err", "mode": MODES[args.mode], "file": args.infile, "sec": round(dt, 4), "tag_valid": False, "error": type(exc).__name__}})
        print(f"ERROR ({type(exc).__name__}): {exc or 'Authentication tag / MAC verification failed'}", file=sys.stderr)
        sys.exit(1)


def cmd_bench(args) -> None:
    run_benchmark(
        sizes=args.sizes,
        modes=args.modes,
        repeat=args.repeat,
        label=args.label,
        password=args.password,
        keep_files=args.keep_files,
    )


def repl() -> None:
    print("AES-Lab REPL. Commands: mode [cbc|gcm|ctr], pad [PKCS7|ANSIX923], enc IN OUT, dec IN OUT, keys, status, quit")
    mode = "gcm"
    pad_scheme = "PKCS7"
    km = KeyManager()
    label = input("Key label: ").strip()
    password = getpass.getpass("Password: ")
    meta, enc_key, mac_key = km.derive_keypair(label, password, for_encrypt=False)
    print(f"Loaded key '{meta['label']}' ({meta['key_id']}, status={meta['status']})")

    while True:
        try:
            parts = input(f"[{mode}|{pad_scheme}]> ").strip().split()
        except EOFError:
            break
        if not parts:
            continue
        cmd = parts[0].lower()
        if cmd in ("quit", "exit"):
            break
        if cmd == "mode" and len(parts) >= 2 and parts[1].lower() in MODES:
            mode = parts[1].lower()
            print("mode ->", MODES[mode])
        elif cmd == "pad" and len(parts) >= 2 and parts[1].upper() in ("PKCS7", "ANSIX923"):
            pad_scheme = parts[1].upper()
            print("padding ->", pad_scheme)
        elif cmd == "status":
            print(f"mode={MODES[mode]}, padding={pad_scheme}, key={meta['label']} ({meta['status']})")
        elif cmd == "keys":
            for k in km.list_keys():
                print(json.dumps(k, ensure_ascii=False))
        elif cmd == "enc" and len(parts) >= 3:
            if meta.get("status") != "active":
                print("ERROR: active key required for encryption")
                continue
            try:
                t0 = time.perf_counter()
                encrypt_file(mode, parts[1], parts[2], enc_key, mac_key, padding_name=pad_scheme, key_id=meta["key_id"])
                dt = time.perf_counter() - t0
                km.inc_use(meta["key_id"])
                logger.info("enc", extra={"extra": {"event": "finish", "mode": MODES[mode], "file": parts[2], "sec": round(dt, 4), "repl": True}})
                print(f"ok ({dt:.3f}s)")
            except Exception as exc:
                logger.error("enc", extra={"extra": {"event": "err", "mode": MODES[mode], "error": type(exc).__name__, "repl": True}})
                print("ERR", type(exc).__name__, exc)
        elif cmd == "dec" and len(parts) >= 3:
            try:
                t0 = time.perf_counter()
                decrypt_file(mode, parts[1], parts[2], enc_key, mac_key)
                dt = time.perf_counter() - t0
                logger.info("dec", extra={"extra": {"event": "finish", "mode": MODES[mode], "file": parts[2], "sec": round(dt, 4), "tag_valid": True, "repl": True}})
                print(f"ok ({dt:.3f}s, tag/MAC valid)")
            except Exception as exc:
                logger.error("dec", extra={"extra": {"event": "err", "mode": MODES[mode], "tag_valid": False, "error": type(exc).__name__, "repl": True}})
                print("ERR", type(exc).__name__, exc)
        else:
            print("unknown command")


def main() -> None:
    p = argparse.ArgumentParser(description="AES-Lab CLI (CBC+HMAC, GCM, CTR+HMAC)")
    sp = p.add_subparsers(dest="cmd", required=True)

    pk = sp.add_parser("key")
    pksp = pk.add_subparsers(dest="action", required=True)
    pk_new = pksp.add_parser("new")
    pk_new.add_argument("--label", required=True)
    pk_new.add_argument("--password")
    pk_new.add_argument("--bits", type=int, choices=[128, 192, 256], default=256)
    pk_new.add_argument("--max-uses", type=int, default=100)
    pksp.add_parser("list")
    pk_rev = pksp.add_parser("revoke")
    pk_rev.add_argument("--id")
    pk_rev.add_argument("--label")
    pk_rot = pksp.add_parser("rotate")
    pk_rot.add_argument("--label", required=True)
    pk_rot.add_argument("--password")
    pk_rot.add_argument("--new-label")

    pe = sp.add_parser("enc")
    pe.add_argument("--in", dest="infile", required=True)
    pe.add_argument("--out", dest="outfile", required=True)
    pe.add_argument("--mode", choices=["cbc", "gcm", "ctr"], required=True)
    pe.add_argument("--label", required=True)
    pe.add_argument("--password")
    pe.add_argument("--aad")
    pe.add_argument("--padding", choices=["PKCS7", "ANSIX923"], default="PKCS7")

    pd = sp.add_parser("dec")
    pd.add_argument("--in", dest="infile", required=True)
    pd.add_argument("--out", dest="outfile", required=True)
    pd.add_argument("--mode", choices=["cbc", "gcm", "ctr"], required=True)
    pd.add_argument("--label", required=True)
    pd.add_argument("--password")
    pd.add_argument("--aad")

    pb = sp.add_parser("bench")
    pb.add_argument("--sizes", nargs="+", required=True)
    pb.add_argument("--modes", nargs="+", choices=["cbc", "gcm", "ctr"], default=["cbc", "gcm"])
    pb.add_argument("--repeat", type=int, default=3)
    pb.add_argument("--label")
    pb.add_argument("--password")
    pb.add_argument("--keep-files", action="store_true")

    sp.add_parser("shell")

    args = p.parse_args()
    if args.cmd == "key":
        cmd_key(args)
    elif args.cmd == "enc":
        cmd_enc(args)
    elif args.cmd == "dec":
        cmd_dec(args)
    elif args.cmd == "bench":
        cmd_bench(args)
    elif args.cmd == "shell":
        repl()


if __name__ == "__main__":
    main()