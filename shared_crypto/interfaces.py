from abc import ABC, abstractmethod

from .models import AesKey, RsaKeys


class IRsaService(ABC):
    @abstractmethod
    def generate_crypto_keys(self) -> RsaKeys:
        pass

    @abstractmethod
    def encrypt(self, public_key: str, plain_text: str) -> str:
        pass

    @abstractmethod
    def decrypt(self, private_key: str, cipher_text: str) -> str:
        pass
        
class IAesService(ABC):
    @abstractmethod
    def generate_secret_key(self) -> AesKey:
        pass

    @abstractmethod
    def encrypt(self, key: AesKey, plain_text: str) -> str:
        pass

    @abstractmethod
    def decrypt(self, aes_key: AesKey, cipher_text: str) -> str:
        pass