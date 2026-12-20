import json, os, stat, tempfile, unittest
from pathlib import Path

from app.core import crypto
from app.core.crypto import (CryptoError, DecryptionError, KeyFileError, KeyUnavailableError,
                             MasterKeyStore, SecretBox)

FAST = dict(n=2**10, r=8, p=1)  # low scrypt cost for tests only


class SecretBoxTests(unittest.TestCase):
    def setUp(self):
        self.master = crypto.generate_master_key()
        self.box = SecretBox.from_master(self.master)
        self.ctx = ["providers", "api_key_enc", "row-1"]

    def test_round_trip_text_and_bytes(self):
        tok = self.box.encrypt("sk-test-123", purpose="provider-key", context=self.ctx)
        self.assertEqual(self.box.decrypt_text(tok, purpose="provider-key", context=self.ctx), "sk-test-123")
        tok = self.box.encrypt(b"\x00\xff", purpose="provider-key", context=self.ctx)
        self.assertEqual(self.box.decrypt(tok, purpose="provider-key", context=self.ctx), b"\x00\xff")

    def test_format_and_no_plaintext(self):
        tok = self.box.encrypt("SUPERSECRETVALUE", purpose="p", context=self.ctx)
        parts = tok.split(":")
        self.assertEqual(len(parts), 4)
        self.assertEqual(parts[0], "v1")
        self.assertEqual(parts[1], self.box.current_key_id)
        self.assertNotIn("SUPERSECRETVALUE", tok)

    def test_nonce_unique(self):
        toks = {self.box.encrypt("same", purpose="p", context=self.ctx) for _ in range(200)}
        self.assertEqual(len(toks), 200)

    def test_tamper_detected(self):
        tok = self.box.encrypt("value", purpose="p", context=self.ctx)
        v, kid, nonce, ct = tok.split(":")
        flipped = ct[:-2] + ("AA" if ct[-2:] != "AA" else "BB")
        with self.assertRaises(DecryptionError):
            self.box.decrypt(":".join([v, kid, nonce, flipped]), purpose="p", context=self.ctx)

    def test_bound_to_row_purpose_and_context_shape(self):
        tok = self.box.encrypt("value", purpose="p", context=["t", "c", "row-1"])
        for purpose, ctx in [("p", ["t", "c", "row-2"]), ("other", ["t", "c", "row-1"]), ("p", ["t", "c"]), ("p", ["t", "c", "row-1", "x"])]:
            with self.assertRaises(DecryptionError):
                self.box.decrypt(tok, purpose=purpose, context=ctx)

    def test_context_delimiter_injection_does_not_collide(self):
        tok = self.box.encrypt("v", purpose="p", context=["a|b", "c"])
        with self.assertRaises(DecryptionError):
            self.box.decrypt(tok, purpose="p", context=["a", "b|c"])

    def test_wrong_key_unknown_vs_swapped_id(self):
        other = SecretBox.from_master(crypto.generate_master_key())
        tok = self.box.encrypt("v", purpose="p", context=self.ctx)
        with self.assertRaises(KeyUnavailableError):
            other.decrypt(tok, purpose="p", context=self.ctx)

    def test_malformed_tokens(self):
        for bad in ["", "garbage", "v1:a:b", "v2:a:b:c", "v1:" + self.box.current_key_id + ":!!:!!", None, 5]:
            with self.assertRaises(DecryptionError):
                self.box.decrypt(bad, purpose="p", context=self.ctx)

    def test_rotation(self):
        old_master, new_master = crypto.generate_master_key(), crypto.generate_master_key()
        old_box = SecretBox.from_master(old_master)
        tok_old = old_box.encrypt("v", purpose="p", context=self.ctx)
        ring = {crypto.key_id_for(old_master): old_master, crypto.key_id_for(new_master): new_master}
        new_box = SecretBox(ring, crypto.key_id_for(new_master))
        self.assertTrue(new_box.needs_rotation(tok_old))
        self.assertEqual(new_box.decrypt_text(tok_old, purpose="p", context=self.ctx), "v")
        tok_new = new_box.reencrypt(tok_old, purpose="p", context=self.ctx)
        self.assertFalse(new_box.needs_rotation(tok_new))
        only_new = SecretBox.from_master(new_master)
        self.assertEqual(only_new.decrypt_text(tok_new, purpose="p", context=self.ctx), "v")

    def test_keyring_validation(self):
        k = crypto.generate_master_key()
        with self.assertRaises(KeyUnavailableError):
            SecretBox({}, "nope")
        with self.assertRaises(CryptoError):
            SecretBox({"wrongid": k}, "wrongid")
        with self.assertRaises(CryptoError):
            crypto.derive_subkey(b"short", "p")

    def test_subkeys_differ_by_purpose(self):
        self.assertNotEqual(crypto.derive_subkey(self.master, "a"), crypto.derive_subkey(self.master, "b"))
        self.assertEqual(crypto.derive_subkey(self.master, "a"), crypto.derive_subkey(self.master, "a"))

    def test_key_id_stable_and_short(self):
        self.assertEqual(crypto.key_id_for(self.master), crypto.key_id_for(self.master))
        self.assertEqual(len(crypto.key_id_for(self.master)), 12)


@unittest.skipUnless(os.name == "posix", "POSIX permission checks")
class KeyStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "secrets" / "master.key"

    def tearDown(self):
        self.tmp.cleanup()

    def test_create_load_and_mode(self):
        store = MasterKeyStore(self.path, protector="file")
        master = store.create()
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(store.load(), master)

    def test_refuses_overwrite(self):
        store = MasterKeyStore(self.path, protector="file")
        store.create()
        with self.assertRaises(KeyFileError):
            store.create()

    def test_refuses_world_readable(self):
        store = MasterKeyStore(self.path, protector="file")
        store.create()
        os.chmod(self.path, 0o644)
        with self.assertRaises(KeyFileError):
            store.load()
        os.chmod(self.path, 0o640)  # group-readable is allowed (VPS service group)
        store.load()

    def test_missing_malformed_and_unknown_header(self):
        store = MasterKeyStore(self.path, protector="file")
        with self.assertRaises(KeyFileError):
            store.load()
        self.path.parent.mkdir(parents=True)
        for body in ["", "OMNIA-KEY-v1\n", "OMNIA-KEY-v1\nAAAA\n", "WHAT\nAAAA\n"]:
            self.path.write_text(body); os.chmod(self.path, 0o600)
            with self.assertRaises(KeyFileError):
                store.load()

    def test_dpapi_header_rejected_off_windows(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text("OMNIA-DPAPI-v1\nAAAA\n"); os.chmod(self.path, 0o600)
        with self.assertRaises(KeyFileError):
            MasterKeyStore(self.path, protector="file").load()

    def test_invalid_protector(self):
        with self.assertRaises(ValueError):
            MasterKeyStore(self.path, protector="magic")


class ExportTests(unittest.TestCase):
    def test_round_trip(self):
        master = crypto.generate_master_key()
        blob = crypto.export_master_key(master, "correct horse battery", **FAST)
        self.assertEqual(crypto.import_master_key(blob, "correct horse battery"), master)
        self.assertNotIn(crypto._b64e(master), blob)

    def test_wrong_passphrase(self):
        blob = crypto.export_master_key(crypto.generate_master_key(), "correct horse battery", **FAST)
        with self.assertRaises(DecryptionError):
            crypto.import_master_key(blob, "wrong passphrase!!")

    def test_short_passphrase_rejected(self):
        with self.assertRaises(CryptoError):
            crypto.export_master_key(crypto.generate_master_key(), "short", **FAST)

    def test_header_tamper_detected(self):
        blob = crypto.export_master_key(crypto.generate_master_key(), "correct horse battery", **FAST)
        doc = json.loads(blob); doc["r"] = 9
        with self.assertRaises(DecryptionError):
            crypto.import_master_key(json.dumps(doc), "correct horse battery")

    def test_parameter_bounds_and_garbage(self):
        blob = json.loads(crypto.export_master_key(crypto.generate_master_key(), "correct horse battery", **FAST))
        for patch in [{"n": 2**25}, {"n": 3}, {"r": 0}, {"p": 99}, {"n": "x"}, {"kdf": "md5"}, {"format": "x"}]:
            with self.assertRaises(DecryptionError):
                crypto.import_master_key(json.dumps({**blob, **patch}), "correct horse battery")
        for junk in ["", "{}", "[]", "not json"]:
            with self.assertRaises(DecryptionError):
                crypto.import_master_key(junk, "correct horse battery")


if __name__ == "__main__":
    unittest.main()
