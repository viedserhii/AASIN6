import base64
import os

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .interfaces import IAesService
from .models import AesKey


class AesService(IAesService):

    KEY_SIZE_BYTES = 32  # AES-256
    IV_SIZE_BYTES = 16   # 128-bit block size

    def generate_secret_key(self) -> AesKey:
        key_bytes = os.urandom(self.KEY_SIZE_BYTES)
        iv_bytes = os.urandom(self.IV_SIZE_BYTES)
        return AesKey(
            key=base64.b64encode(key_bytes).decode("ascii"),
            iv=base64.b64encode(iv_bytes).decode("ascii"),
        )

    def _validate_and_decode_key(self, aes_key: AesKey) -> tuple[bytes, bytes]:
        if aes_key is None or not aes_key.key or not aes_key.iv:
            raise ValueError("AES key and IV must not be empty.")
        key_bytes = base64.b64decode(aes_key.key, validate=True)
        iv_bytes = base64.b64decode(aes_key.iv, validate=True)
        if len(key_bytes) not in (16, 24, 32):
            raise ValueError(f"Invalid AES key length: {len(key_bytes)} bytes.")
        if len(iv_bytes) != self.IV_SIZE_BYTES:
            raise ValueError(f"Invalid AES IV length: {len(iv_bytes)} bytes (expected 16).")
        return key_bytes, iv_bytes

    def encrypt(self, aes_key: AesKey, plain_text: str) -> str:
        if plain_text is None:
            raise ValueError("Plain text must not be None.")

        key_bytes, iv_bytes = self._validate_and_decode_key(aes_key)

        padder = padding.PKCS7(algorithms.AES.block_size).padder()
        padded_data = padder.update(plain_text.encode("utf-8")) + padder.finalize()

        cipher = Cipher(algorithms.AES(key_bytes), modes.CBC(iv_bytes))
        encryptor = cipher.encryptor()
        cipher_bytes = encryptor.update(padded_data) + encryptor.finalize()
        return base64.b64encode(cipher_bytes).decode("ascii")

    def decrypt(self, aes_key: AesKey, cipher_text: str) -> str:
        if not cipher_text:
            raise ValueError("Cipher text must not be empty.")

        key_bytes, iv_bytes = self._validate_and_decode_key(aes_key)
        cipher_bytes = base64.b64decode(cipher_text, validate=True)

        cipher = Cipher(algorithms.AES(key_bytes), modes.CBC(iv_bytes))
        decryptor = cipher.decryptor()
        padded_data = decryptor.update(cipher_bytes) + decryptor.finalize()

        unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
        plain_bytes = unpadder.update(padded_data) + unpadder.finalize()
        return plain_bytes.decode("utf-8")
