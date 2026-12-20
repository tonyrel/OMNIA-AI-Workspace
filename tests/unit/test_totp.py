import unittest
from app.core import totp

SHA1_KEY = b"12345678901234567890"
SHA256_KEY = b"12345678901234567890123456789012"
SHA512_KEY = b"1234567890123456789012345678901234567890123456789012345678901234"


class Rfc4226Tests(unittest.TestCase):
    def test_hotp_vectors(self):
        expected = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"]
        self.assertEqual([totp.hotp(SHA1_KEY, i) for i in range(10)], expected)


class Rfc6238Tests(unittest.TestCase):
    VECTORS = [  # time, sha1, sha256, sha512 (8 digits) from RFC 6238 Appendix B
        (59, "94287082", "46119246", "90693936"),
        (1111111109, "07081804", "68084774", "25091201"),
        (1111111111, "14050471", "67062674", "99943326"),
        (1234567890, "89005924", "91819424", "93441116"),
        (2000000000, "69279037", "90698825", "38618901"),
        (20000000000, "65353130", "77737706", "47863826"),
    ]

    def test_vectors(self):
        for t, s1, s256, s512 in self.VECTORS:
            with self.subTest(t=t):
                self.assertEqual(totp.totp_at(SHA1_KEY, t, digits=8, algo="SHA1"), s1)
                self.assertEqual(totp.totp_at(SHA256_KEY, t, digits=8, algo="SHA256"), s256)
                self.assertEqual(totp.totp_at(SHA512_KEY, t, digits=8, algo="SHA512"), s512)


class VerifyTests(unittest.TestCase):
    def setUp(self):
        self.secret = totp.generate_secret()
        self.key = totp._decode_secret(self.secret)
        self.now = 1_800_000_000.0

    def code(self, offset=0):
        return totp.totp_at(self.key, self.now + offset * 30)

    def test_secret_shape(self):
        self.assertEqual(len(totp._decode_secret(self.secret)), 20)
        self.assertNotIn("=", self.secret)
        self.assertNotEqual(self.secret, totp.generate_secret())

    def test_accepts_current_and_adjacent(self):
        cur = totp.time_step(self.now)
        self.assertEqual(totp.verify(self.secret, self.code(0), self.now), cur)
        self.assertEqual(totp.verify(self.secret, self.code(-1), self.now), cur - 1)
        self.assertEqual(totp.verify(self.secret, self.code(1), self.now), cur + 1)

    def test_rejects_outside_window(self):
        self.assertIsNone(totp.verify(self.secret, self.code(2), self.now))
        self.assertIsNone(totp.verify(self.secret, self.code(-2), self.now))

    def test_replay_rejected(self):
        step = totp.verify(self.secret, self.code(0), self.now)
        self.assertIsNone(totp.verify(self.secret, self.code(0), self.now, last_step=step))
        self.assertIsNone(totp.verify(self.secret, self.code(-1), self.now, last_step=step))
        self.assertEqual(totp.verify(self.secret, self.code(1), self.now, last_step=step), step + 1)

    def test_bad_input(self):
        for bad in ["", "12345", "1234567", "abcdef", None, "12 34 5"]:
            self.assertIsNone(totp.verify(self.secret, bad, self.now))
        self.assertIsNone(totp.verify("not base32 !!", "123456", self.now))

    def test_spaces_in_code_ok(self):
        c = self.code(0)
        self.assertIsNotNone(totp.verify(self.secret, c[:3] + " " + c[3:], self.now))

    def test_provisioning_uri(self):
        uri = totp.provisioning_uri("ABCDEF", "owner@x", "OMNIA")
        self.assertTrue(uri.startswith("otpauth://totp/OMNIA%3Aowner%40x?"))
        self.assertIn("secret=ABCDEF", uri)
        self.assertIn("issuer=OMNIA", uri)


class RecoveryCodeTests(unittest.TestCase):
    def test_generation(self):
        codes = totp.generate_recovery_codes(10)
        self.assertEqual(len(set(codes)), 10)
        for c in codes:
            self.assertRegex(c, r"^[A-Z2-9]{5}-[A-Z2-9]{5}$")
            self.assertTrue(set(c.replace("-", "")) <= set(totp.RECOVERY_ALPHABET))
        self.assertEqual(len(totp.RECOVERY_ALPHABET), 32)
        for ch in "IO01":
            self.assertNotIn(ch, totp.RECOVERY_ALPHABET)

    def test_normalize(self):
        self.assertEqual(totp.normalize_recovery_code(" abcde fghjk "), "ABCDE-FGHJK")
        self.assertEqual(totp.normalize_recovery_code("abcde-fghjk"), "ABCDE-FGHJK")
        for bad in ["", None, "ABCDE-FGHJ", "ABCDE-FGHJ0", "ABCDE-FGHJKL", "ÄBCDE-FGHJK"]:
            self.assertIsNone(totp.normalize_recovery_code(bad))


if __name__ == "__main__":
    unittest.main()
