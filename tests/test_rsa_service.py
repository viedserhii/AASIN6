# Юніт тести дл RSA

import base64
import unittest

from shared_crypto import RsaService


class TestRsaService(unittest.TestCase):
    def setUp(self) -> None:
        self.service = RsaService()
        self.keys = self.service.generate_crypto_keys()

    def test_generate_crypto_keys_returns_valid_base64_pair(self) -> None:
        self.assertTrue(self.keys.public_key)
        self.assertTrue(self.keys.private_key)
        # Ensure both are valid Base64 strings
        self.assertGreater(len(base64.b64decode(self.keys.public_key)), 0)
        self.assertGreater(len(base64.b64decode(self.keys.private_key)), 0)

    def test_encrypt_decrypt_roundtrip_ascii_and_unicode(self) -> None:
        messages = [
            "RSA encrypted world!",
            "Тестування шифрування кирилиці 🔐",
            '{"sessionId": "abc-123", "key": "secret", "iv": "vector"}',
            "",
        ]
        for msg in messages:
            with self.subTest(msg=msg):
                cipher_text = self.service.encrypt(self.keys.public_key, msg)
                self.assertIsInstance(cipher_text, str)
                self.assertNotEqual(cipher_text, msg)
                # Ensure output is valid Base64
                base64.b64decode(cipher_text, validate=True)

                decrypted = self.service.decrypt(self.keys.private_key, cipher_text)
                self.assertEqual(decrypted, msg)

    def test_encrypt_is_probabilistic_with_oaep(self) -> None:
        plain_text = "Repeated message"
        ct1 = self.service.encrypt(self.keys.public_key, plain_text)
        ct2 = self.service.encrypt(self.keys.public_key, plain_text)
        self.assertNotEqual(ct1, ct2)
        self.assertEqual(self.service.decrypt(self.keys.private_key, ct1), plain_text)
        self.assertEqual(self.service.decrypt(self.keys.private_key, ct2), plain_text)

    def test_decrypt_with_wrong_private_key_fails(self) -> None:
        other_keys = self.service.generate_crypto_keys()
        cipher_text = self.service.encrypt(self.keys.public_key, "Top secret")
        with self.assertRaises(ValueError):
            self.service.decrypt(other_keys.private_key, cipher_text)

    def test_encrypt_with_empty_key_raises(self) -> None:
        with self.assertRaises(ValueError):
            self.service.encrypt("", "data")


if __name__ == "__main__":
    unittest.main()
