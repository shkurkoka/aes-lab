import hashlib
import json
import os
import time
from typing import Dict, List, Optional, Tuple
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from config import (
    AES_KEY_BYTES,
    HMAC_KEY_BYTES,
    ITERATIONS,
    KEYSTORE_PATH,
    MAX_KEY_AGE_DAYS,
    MAX_KEY_USES,
)


class KeyManager:
    def __init__(self, path: str = KEYSTORE_PATH):
        self.path = path
        self.db = {"keys": []}
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                self.db = json.load(f)

    def save(self) -> None:
        parent = os.path.dirname(self.path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(self.db, f, ensure_ascii=False, indent=2)

    @staticmethod
    def _derive(password: bytes, salt: bytes, length: int, iterations: int) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=length,
            salt=salt,
            iterations=iterations,
        )
        return kdf.derive(password)

    def new_key(
        self,
        label: str,
        password: str,
        iterations: int = ITERATIONS,
        key_bytes: int = AES_KEY_BYTES,
        max_uses: int = MAX_KEY_USES,
    ) -> Dict:
        if key_bytes not in (16, 24, 32):
            raise ValueError("AES key length must be 16, 24, or 32 bytes (128/192/256 bits)")
        if iterations < 10_000:
            raise ValueError("Iterations must be >= 10000")
        if any(k["label"] == label for k in self.db["keys"]):
            raise ValueError(f"Key label '{label}' already exists")

        salt = os.urandom(16)
        key_material = self._derive(
            password.encode("utf-8"), salt, key_bytes + HMAC_KEY_BYTES, iterations
        )
        enc_key = key_material[:key_bytes]
        key_id = hashlib.sha256(enc_key).hexdigest()[:16]

        if any(k["key_id"] == key_id for k in self.db["keys"]):
            raise ValueError("Key reuse prohibited: identical key material detected")

        meta = {
            "label": label,
            "key_id": key_id,
            "salt": salt.hex(),
            "iterations": iterations,
            "kdf": "PBKDF2-HMAC-SHA256",
            "key_bits": key_bytes * 8,
            "created_at": int(time.time()),
            "uses": 0,
            "max_uses": max_uses,
            "status": "active",
            "revoked_at": None,
        }
        self.db["keys"].append(meta)
        self.save()
        return meta

    def list_keys(self) -> List[Dict]:
        return self.db["keys"]

    def get_meta(self, label: Optional[str] = None, key_id: Optional[str] = None) -> Dict:
        for k in self.db["keys"]:
            if label and k["label"] == label:
                return k
            if key_id and k["key_id"] == key_id:
                return k
        raise ValueError("Key not found")

    def derive_keypair(
        self, label: str, password: str, for_encrypt: bool = False
    ) -> Tuple[Dict, bytes, bytes]:
        meta = self.get_meta(label=label)
        if for_encrypt and meta.get("status") != "active":
            raise ValueError(
                f"Key '{label}' ({meta['key_id']}) is {meta.get('status')}; cannot use for new encryption"
            )
        salt = bytes.fromhex(meta["salt"])
        key_bytes = meta.get("key_bits", AES_KEY_BYTES * 8) // 8
        key_material = self._derive(
            password.encode("utf-8"),
            salt,
            key_bytes + HMAC_KEY_BYTES,
            meta["iterations"],
        )
        enc_key = key_material[:key_bytes]
        mac_key = key_material[key_bytes:]
        # Перевірка, що введений пароль відповідає key_id
        actual_id = hashlib.sha256(enc_key).hexdigest()[:16]
        if actual_id != meta["key_id"]:
            raise ValueError("Invalid password for selected key label")
        return meta, enc_key, mac_key

    def check_rotation_warning(self, meta: Dict) -> Optional[str]:
        max_uses = meta.get("max_uses", MAX_KEY_USES)
        if meta.get("uses", 0) >= max_uses:
            return f"Key '{meta['label']}' reached max_uses ({max_uses}); rotation recommended."
        age_days = (time.time() - meta.get("created_at", time.time())) / 86400.0
        if age_days >= MAX_KEY_AGE_DAYS:
            return f"Key '{meta['label']}' is {age_days:.0f} days old; rotation recommended."
        return None

    def inc_use(self, key_id: str) -> None:
        for k in self.db["keys"]:
            if k["key_id"] == key_id:
                k["uses"] = k.get("uses", 0) + 1
                break
        self.save()

    def revoke_key(self, key_id: Optional[str] = None, label: Optional[str] = None) -> Dict:
        meta = self.get_meta(label=label, key_id=key_id)
        if meta.get("status") == "revoked":
            return meta
        meta["status"] = "revoked"
        meta["revoked_at"] = int(time.time())
        self.save()
        return meta