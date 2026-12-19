import argparse
from dataclasses import dataclass
import json
import os
import sys
import uuid

import httpx

from shared_crypto import AesService, IAesService, IRsaService, RsaService


@dataclass(frozen=True)
class SecureMessageResult:
# езультат надсилання одного повідомлення через щойно встановлений зашифрований канал

    rsa_id: str
    session_id: str
    decrypted_reply: str


class SecureChannelClient:
    #Координує отримання ключа RSA, встановлення з’єднання за алгоритмом AES та обмін зашифрованими повідомленнями
    
    def __init__(
        self,
        base_url: str,
        rsa_service: IRsaService | None = None,
        aes_service: IAesService | None = None,
        timeout: float = 10.0,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._rsa_service = rsa_service or RsaService()
        self._aes_service = aes_service or AesService()
        self._timeout = timeout

    def send_secure_message(self, user_message: str) -> SecureMessageResult:
# Виконання послідовності гібридного шифрування для одного повідомлення
        with httpx.Client(base_url=self._base_url, timeout=self._timeout) as http:
            # 1. Запит у сервера випадкового відкритого ключа RSA
            key_response = http.get("/api/crypto-keys/rsa-public-key/random")
            key_response.raise_for_status()
            public_key_b64 = key_response.text.strip()
            rsa_id = key_response.headers.get("x-rsa-id")
            if not rsa_id:
                raise RuntimeError("Server response is missing the 'x-rsa-id' header.")

            # 2. Створення симетричного секретного ключа AES та IV
            aes_key = self._aes_service.generate_secret_key()

            # 3. Створення унікального ідентифікатора сеансу
            session_id = str(uuid.uuid4())

            # 4. Шифрування інформації про сеанс (sessionId + ключ AES + IV) за допомогою відкритого ключа RSA сервера
            handshake_payload = json.dumps(
                {
                    "sessionId": session_id,
                    "key": aes_key.key,
                    "iv": aes_key.iv,
                }
            )
            encrypted_handshake = self._rsa_service.encrypt(public_key_b64, handshake_payload)

            # 5. Надсилання зашифрованих параметрів сеансу на сервер із заголовком x-rsa-id
            handshake_response = http.post(
                "/api/secure-channel/handshake",
                headers={"x-rsa-id": rsa_id},
                json={"encryptedPayload": encrypted_handshake},
            )
            handshake_response.raise_for_status()

            # 6. Шифрування повідомлення користувача за допомогою симетричного ключа AES
            encrypted_message = self._aes_service.encrypt(aes_key, user_message)

            # 7. Надсилання зашифрованого повідомлення із заголовком x-session-id
            message_response = http.post(
                "/api/secure-channel/message",
                headers={"x-session-id": session_id},
                json={"cipherText": encrypted_message},
            )
            message_response.raise_for_status()
            encrypted_reply = message_response.json()["cipherText"]

            # 8. Розшифрування відповіді сервера за допомогою AES ключа сеансу
            decrypted_reply = self._aes_service.decrypt(aes_key, encrypted_reply)
            return SecureMessageResult(
                rsa_id=rsa_id,
                session_id=session_id,
                decrypted_reply=decrypted_reply,
            )


def run_interactive_cli(base_url: str) -> int:
#   Запуск циклу інтерактивної консолі, що запитує у користувача повідомлення
    client = SecureChannelClient(base_url=base_url)
    print(f"Connected to server: {base_url}")
    print("Enter a message to send securely (or type 'exit' to quit).\n")

    while True:
        try:
            user_message = input("Your message > ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting client.")
            return 0

        if not user_message:
            print("Message cannot be empty. Please try again.")
            continue
        if user_message.lower() in {"exit", "quit"}:
            print("Goodbye!")
            return 0

        try:
            result = client.send_secure_message(user_message)
            print(f"  [RSA Key ID]  : {result.rsa_id}")
            print(f"  [Session ID]  : {result.session_id}")
            print(f"  [Server Reply]: {result.decrypted_reply}\n")
        except httpx.HTTPError as exc:
            print(f"  [Network/HTTP Error]: {exc}\n", file=sys.stderr)
        except Exception as exc:
            print(f"  [Error]: {exc}\n", file=sys.stderr)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Console client for Lab Work #6 encrypted communication channel."
    )
    parser.add_argument(
        "--server",
        default=os.getenv("SERVER_URL", "http://127.0.0.1:8000"),
        help="Base URL of the Web API server (default: http://127.0.0.1:8000).",
    )
    args = parser.parse_args()
    return run_interactive_cli(args.server)


if __name__ == "__main__":
    raise SystemExit(main())
