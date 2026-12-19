import json
import unittest
import uuid

from fastapi.testclient import TestClient

from server.app import create_app
from shared_crypto import AesService, RsaService


class TestEncryptedChannelApi(unittest.TestCase):
    def setUp(self) -> None:
        self.app = create_app(initial_key_count=10)
        self.rsa_service = RsaService()
        self.aes_service = AesService()

    def test_startup_initializes_10_rsa_key_pairs(self) -> None:
        with TestClient(self.app) as client:
            res = client.get("/health")
            self.assertEqual(res.status_code, 200)
            data = res.json()
            self.assertEqual(data["status"], "healthy")
            self.assertEqual(data["rsaKeyPairsCount"], 10)

    def test_generate_and_fetch_rsa_public_key(self) -> None:
        with TestClient(self.app) as client:
            gen_res = client.post("/api/crypto-keys/generate/rsa-keys")
            self.assertEqual(gen_res.status_code, 200)
            key_id = gen_res.json()["id"]
            self.assertIsInstance(key_id, int)
            self.assertEqual(key_id, 11)

            pub_res = client.get(f"/api/crypto-keys/rsa-public-key/{key_id}")
            self.assertEqual(pub_res.status_code, 200)
            self.assertTrue(len(pub_res.text) > 100)
            self.assertEqual(pub_res.headers.get("x-rsa-id"), str(key_id))

    def test_get_nonexistent_rsa_public_key_returns_404(self) -> None:
        with TestClient(self.app) as client:
            res = client.get("/api/crypto-keys/rsa-public-key/99999")
            self.assertEqual(res.status_code, 404)

    def test_openapi_schema_is_exposed(self) -> None:
        with TestClient(self.app) as client:
            res = client.get("/openapi.json")
            self.assertEqual(res.status_code, 200)
            schema = res.json()
            self.assertIn("/api/crypto-keys/generate/rsa-keys", schema["paths"])
            self.assertIn("/api/crypto-keys/rsa-public-key/{key_id}", schema["paths"])
            self.assertIn("/api/secure-channel/handshake", schema["paths"])
            self.assertIn("/api/secure-channel/message", schema["paths"])

    def test_full_secure_channel_sequence_diagram(self) -> None:
        with TestClient(self.app) as client:
            # Step 1: Request random RSA public key
            pub_res = client.get("/api/crypto-keys/rsa-public-key/random")
            self.assertEqual(pub_res.status_code, 200)
            public_key_b64 = pub_res.text
            rsa_id = pub_res.headers.get("x-rsa-id")
            self.assertIsNotNone(rsa_id)

            # Step 2-3: Client generates AES key/IV and session ID
            aes_key = self.aes_service.generate_secret_key()
            session_id = str(uuid.uuid4())

            # Step 4: Client encrypts session payload with server's RSA public key
            payload = json.dumps(
                {
                    "sessionId": session_id,
                    "key": aes_key.key,
                    "iv": aes_key.iv,
                }
            )
            encrypted_payload = self.rsa_service.encrypt(public_key_b64, payload)

            # Step 5: Handshake with x-rsa-id header
            hs_res = client.post(
                "/api/secure-channel/handshake",
                headers={"x-rsa-id": rsa_id},
                json={"encryptedPayload": encrypted_payload},
            )
            self.assertEqual(hs_res.status_code, 200)
            self.assertEqual(hs_res.json()["status"], "ok")
            self.assertEqual(hs_res.json()["sessionId"], session_id)

            # Step 6-7: Encrypt message with AES and send with x-session-id header
            original_text = "Привіт, сервере! Це зашифроване повідомлення."
            encrypted_msg = self.aes_service.encrypt(aes_key, original_text)
            msg_res = client.post(
                "/api/secure-channel/message",
                headers={"x-session-id": session_id},
                json={"cipherText": encrypted_msg},
            )
            self.assertEqual(msg_res.status_code, 200)
            self.assertEqual(msg_res.headers.get("x-session-id"), session_id)

            # Step 8: Decrypt server response
            decrypted_reply = self.aes_service.decrypt(aes_key, msg_res.json()["cipherText"])
            self.assertTrue(decrypted_reply.startswith(original_text))
            self.assertIn("Received:", decrypted_reply)

    def test_message_with_unknown_session_returns_404(self) -> None:
        with TestClient(self.app) as client:
            res = client.post(
                "/api/secure-channel/message",
                headers={"x-session-id": "nonexistent-session"},
                json={"cipherText": "AAAA"},
            )
            self.assertEqual(res.status_code, 404)

    def test_handshake_missing_rsa_id_header_returns_400(self) -> None:
        with TestClient(self.app) as client:
            res = client.post(
                "/api/secure-channel/handshake",
                json={"encryptedPayload": "AAAA"},
            )
            self.assertEqual(res.status_code, 400)


if __name__ == "__main__":
    unittest.main()
