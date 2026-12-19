# Спільні криптографічні моделі як для сервера, так і для консольного клієнта.

from dataclasses import dataclass


@dataclass(frozen=True)
class RsaKeys:
   # Пара ключів RSA, закодованих у форматі Base64 (відкритий ключ у форматі DER SPKI, закритий ключ у форматі DER PKCS#8).
    public_key: str
    private_key: str


@dataclass(frozen=True)
class AesKey:
    #Симетричний ключ AES та вектор ініціалізації (IV), закодовані у форматі Base64.
    key: str
    iv: str
