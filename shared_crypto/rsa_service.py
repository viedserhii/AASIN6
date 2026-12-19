
import base64

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .interfaces import IRsaService
from .models import RsaKeys


class RsaService(IRsaService):

    def __init__(self, key_size: int = 2048) -> None:
        self._key_size = key_size
        self._padding = padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        )

    def generate_crypto_keys(self) -> RsaKeys:
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=self._key_size,
        )
        public_key = private_key.public_key()

        public_der = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        private_der = private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

        return RsaKeys(
            public_key=base64.b64encode(public_der).decode("ascii"),
            private_key=base64.b64encode(private_der).decode("ascii"),
        )

    def encrypt(self, public_key: str, plain_text: str) -> str:
        if not public_key:
            raise ValueError("Public key must not be empty.")
        if plain_text is None:
            raise ValueError("Plain text must not be None.")

        public_der = base64.b64decode(public_key, validate=True)
        loaded_key = serialization.load_der_public_key(public_der)
        if not isinstance(loaded_key, rsa.RSAPublicKey):
            raise ValueError("Provided key is not a valid RSA public key.")

        cipher_bytes = loaded_key.encrypt(
            plain_text.encode("utf-8"),
            self._padding,
        )
        return base64.b64encode(cipher_bytes).decode("ascii")

    def decrypt(self, private_key: str, cipher_text: str) -> str:
        if not private_key:
            raise ValueError("Private key must not be empty.")
        if not cipher_text:
            raise ValueError("Cipher text must not be empty.")

        private_der = base64.b64decode(private_key, validate=True)
        loaded_key = serialization.load_der_private_key(private_der, password=None)
        if not isinstance(loaded_key, rsa.RSAPrivateKey):
            raise ValueError("Provided key is not a valid RSA private key.")

        cipher_bytes = base64.b64decode(cipher_text, validate=True)
        plain_bytes = loaded_key.decrypt(cipher_bytes, self._padding)
        return plain_bytes.decode("utf-8")
