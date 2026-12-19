import base64
import unittest

from shared_crypto import AesKey, AesService


class TestAesService(unittest.TestCase):
    def setUp(self) -> None:
        self.service = AesService()
        self.aes_key = self.service.generate_secret_key()

    def test_generate_secret_key_returns_256bit_key_and_128bit_iv(self) -> None:
        key_bytes = base64.b64decode(self.aes_key.key, validate=True)
        iv_bytes = base64.b64decode(self.aes_key.iv, validate=True)
        self.assertEqual(len(key_bytes), 32)
        self.assertEqual(len(iv_bytes), 16)

    def test_encrypt_decrypt_roundtrip_ascii_unicode_and_long_text(self) -> None:
        messages = [
            "Hello, AES-256-CBC!",
            "Захищений канал зв'язку між клієнтом та сервером 🛡️",
            "A" * 1000,
            "",
        ]
        for msg in messages:
            with self.subTest(msg_len=len(msg)):
                cipher_text = self.service.encrypt(self.aes_key, msg)
                self.assertIsInstance(cipher_text, str)
                base64.b64decode(cipher_text, validate=True)

                decrypted = self.service.decrypt(self.aes_key, cipher_text)
                self.assertEqual(decrypted, msg)

    def test_decrypt_with_wrong_key_fails(self) -> None:
        wrong_key = self.service.generate_secret_key()
        cipher_text = self.service.encrypt(self.aes_key, "Sensitive payload")
        with self.assertRaises(Exception):
            self.service.decrypt(wrong_key, cipher_text)

    def test_invalid_iv_length_raises(self) -> None:
        bad_key = AesKey(
            key=self.aes_key.key,
            iv=base64.b64encode(b"short").decode("ascii"),
        )
        with self.assertRaises(ValueError):
            self.service.encrypt(bad_key, "data")


if __name__ == "__main__":
    unittest.main()
