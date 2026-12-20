import io, logging, unittest
from pathlib import PureWindowsPath
from app.core import redaction as rd
from app.core.datadir import UnsafeDataDirError, assert_data_dir_safe, detect_synced_folder


class RedactionTests(unittest.TestCase):
    def tearDown(self):
        rd.clear_registered()

    def test_provider_key_shapes(self):
        samples = [
            "sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUV",
            "sk-proj-abcdefghijklmnopqrstuvwxyz012345",
            "sk-or-v1-abcdef0123456789abcdef",
            "AIzaSyA1234567890abcdefghijklmnopqrstuv",
        ]
        for s in samples:
            out = rd.redact(f"calling provider with {s} now")
            self.assertNotIn(s, out); self.assertIn(rd.REDACTED, out)

    def test_bearer_and_kv(self):
        self.assertNotIn("abcdef123456", rd.redact("Authorization: Bearer abcdef123456xyz"))
        self.assertEqual(rd.redact("password=hunter2hunter2"), "password=[REDACTED]")
        self.assertNotIn("topsecret", rd.redact('{"api_key": "topsecret"}'.replace('": "', '=')))

    def test_registered_literal(self):
        rd.register_secret("my-weird-secret-value")
        self.assertNotIn("weird", rd.redact("oops my-weird-secret-value leaked"))

    def test_normal_text_untouched(self):
        t = "User opened project GOLDENCAST and ran 3 steps"
        self.assertEqual(rd.redact(t), t)
        self.assertEqual(rd.redact(""), "")

    def test_logging_filter_message_args_and_exception(self):
        stream = io.StringIO()
        h = logging.StreamHandler(stream); h.addFilter(rd.RedactingFilter())
        log = logging.getLogger("omnia.test"); log.handlers = [h]; log.setLevel(logging.INFO); log.propagate = False
        key = "sk-ant-api03-ZZZZZZZZZZZZZZZZZZZZ"
        log.info("key is %s", key)
        try:
            raise RuntimeError(f"failed with {key}")
        except RuntimeError:
            log.exception("boom")
        self.assertNotIn(key, stream.getvalue())
        self.assertIn("boom", stream.getvalue())


class DataDirTests(unittest.TestCase):
    def test_detects_names(self):
        for p in [r"C:\Users\me\OneDrive\OMNIA\data", r"C:\Users\me\OneDrive - Company\x", r"D:\Dropbox\omnia",
                  r"C:\Users\me\Google Drive\omnia", "/home/me/Dropbox/omnia"]:
            self.assertIsNotNone(detect_synced_folder(p, env={}), p)

    def test_safe_paths(self):
        for p in [r"C:\OMNIA\data", "/var/lib/omnia", "/home/me/omnia/data"]:
            self.assertIsNone(detect_synced_folder(p, env={}), p)

    def test_env_based_detection_case_insensitive(self):
        env = {"OneDrive": r"D:\Cloud\Mine"}
        self.assertIsNotNone(detect_synced_folder(r"d:\cloud\mine\omnia", env=env))
        self.assertIsNone(detect_synced_folder(r"D:\Cloud\Other", env=env))
        self.assertIsNone(detect_synced_folder(r"D:\Cloud\MineExtra", env=env))

    def test_assert_and_force(self):
        with self.assertRaises(UnsafeDataDirError):
            assert_data_dir_safe(r"C:\Users\me\OneDrive\omnia", env={})
        assert_data_dir_safe(r"C:\Users\me\OneDrive\omnia", force=True, env={})
        assert_data_dir_safe(PureWindowsPath(r"C:\OMNIA\data"), env={})


if __name__ == "__main__":
    unittest.main()
