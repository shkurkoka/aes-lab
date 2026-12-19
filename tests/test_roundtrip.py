import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography.exceptions import InvalidSignature, InvalidTag
from crypto_aes import (
    decrypt_cbc_hmac,
    decrypt_ctr_hmac,
    decrypt_gcm,
    encrypt_cbc_hmac,
    encrypt_ctr_hmac,
    encrypt_gcm,
)
from key_manager import KeyManager
from tamper_demo import tamper


class TestAESLab(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.enc_key = os.urandom(32)
        self.mac_key = os.urandom(32)

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, name: str, data: bytes) -> str:
        p = os.path.join(self.dir, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def _read(self, path: str) -> bytes:
        with open(path, "rb") as f:
            return f.read()

    def test_gcm_roundtrip_and_aad(self):
        src = self._write("src.bin", os.urandom(5000))
        enc = os.path.join(self.dir, "src.gcm.enc")
        dec = os.path.join(self.dir, "src.gcm.dec")
        encrypt_gcm(src, enc, self.enc_key, aad=b"user:kyrylo")
        decrypt_gcm(enc, dec, self.enc_key, aad=b"user:kyrylo")
        self.assertEqual(self._read(src), self._read(dec))

        bad_dec = os.path.join(self.dir, "bad.dec")
        with self.assertRaises(InvalidTag):
            decrypt_gcm(enc, bad_dec, self.enc_key, aad=b"user:other")
        self.assertFalse(os.path.exists(bad_dec))

    def test_cbc_pkcs7_and_ansix923(self):
        src = self._write("cbc.bin", b"Hello AES-CBC-HMAC!" * 100)
        for pad in ("PKCS7", "ANSIX923"):
            enc = os.path.join(self.dir, f"cbc_{pad}.enc")
            dec = os.path.join(self.dir, f"cbc_{pad}.dec")
            encrypt_cbc_hmac(src, enc, self.enc_key, self.mac_key, padding_name=pad)
            decrypt_cbc_hmac(enc, dec, self.enc_key, self.mac_key)
            self.assertEqual(self._read(src), self._read(dec))

    def test_ctr_roundtrip(self):
        src = self._write("ctr.bin", os.urandom(1234))
        enc = os.path.join(self.dir, "ctr.enc")
        dec = os.path.join(self.dir, "ctr.dec")
        encrypt_ctr_hmac(src, enc, self.enc_key, self.mac_key)
        decrypt_ctr_hmac(enc, dec, self.enc_key, self.mac_key)
        self.assertEqual(self._read(src), self._read(dec))

    def test_empty_and_multichunk(self):
        for name, data in (("empty.bin", b""), ("big.bin", os.urandom(2_200_000))):
            src = self._write(name, data)
            enc_g = os.path.join(self.dir, name + ".gcm")
            dec_g = os.path.join(self.dir, name + ".gcm.dec")
            encrypt_gcm(src, enc_g, self.enc_key)
            decrypt_gcm(enc_g, dec_g, self.enc_key)
            self.assertEqual(data, self._read(dec_g))

            enc_c = os.path.join(self.dir, name + ".cbc")
            dec_c = os.path.join(self.dir, name + ".cbc.dec")
            encrypt_cbc_hmac(src, enc_c, self.enc_key, self.mac_key)
            decrypt_cbc_hmac(enc_c, dec_c, self.enc_key, self.mac_key)
            self.assertEqual(data, self._read(dec_c))

    def test_tamper_detection(self):
        src = self._write("t.bin", os.urandom(1024))
        enc_g = os.path.join(self.dir, "t.gcm")
        encrypt_gcm(src, enc_g, self.enc_key)
        for target in ("ciphertext", "tag", "header"):
            bad = tamper(enc_g, target=target, out_path=os.path.join(self.dir, f"g_{target}.enc"))
            out = os.path.join(self.dir, f"g_{target}.dec")
            with self.assertRaises((InvalidTag, ValueError)):
                decrypt_gcm(bad, out, self.enc_key)
            self.assertFalse(os.path.exists(out))

        enc_c = os.path.join(self.dir, "t.cbc")
        encrypt_cbc_hmac(src, enc_c, self.enc_key, self.mac_key)
        for target in ("ciphertext", "tag", "header"):
            bad = tamper(enc_c, target=target, out_path=os.path.join(self.dir, f"c_{target}.enc"))
            out = os.path.join(self.dir, f"c_{target}.dec")
            with self.assertRaises((InvalidSignature, ValueError)):
                decrypt_cbc_hmac(bad, out, self.enc_key, self.mac_key)
            self.assertFalse(os.path.exists(out))

    def test_key_lifecycle_and_revoke(self):
        ks_path = os.path.join(self.dir, "ks.json")
        km = KeyManager(path=ks_path)
        m = km.new_key("default", "StrongPass#2026", iterations=10_000)
        with self.assertRaises(ValueError):
            km.new_key("default", "OtherPass#2026", iterations=10_000)
        km.revoke_key(key_id=m["key_id"])
        with self.assertRaises(ValueError):
            km.derive_keypair("default", "StrongPass#2026", for_encrypt=True)
        meta, _, _ = km.derive_keypair("default", "StrongPass#2026", for_encrypt=False)
        self.assertEqual(meta["status"], "revoked")


if __name__ == "__main__":
    unittest.main(verbosity=2)