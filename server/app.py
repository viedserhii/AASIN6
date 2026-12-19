from contextlib import asynccontextmanager
from datetime import datetime, timezone
import json
from typing import Optional

from fastapi import FastAPI, Header, HTTPException, Response, status
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from shared_crypto import AesKey, AesService, RsaService
from .storage import InMemoryKeyStore

INITIAL_RSA_KEY_PAIRS = 10


class GenerateRsaResponse(BaseModel):
    id: int = Field(..., description="Integer identifier of the generated RSA key pair.")


class HandshakeRequest(BaseModel):
    encryptedPayload: str = Field(
        ...,
        description=(
            "Base64 RSA-encrypted JSON payload containing "
            "{'sessionId': str, 'key': str, 'iv': str}."
        ),
    )


class HandshakeResponse(BaseModel):
    status: str = Field(default="ok", description="Confirmation status.")
    sessionId: str = Field(..., description="Registered session identifier.")
    message: str = Field(..., description="Human-readable confirmation message.")


class EncryptedMessageRequest(BaseModel):
    cipherText: str = Field(
        ...,
        description="Base64 AES-encrypted message from the client.",
    )


class EncryptedMessageResponse(BaseModel):
    cipherText: str = Field(
        ...,
        description="Base64 AES-encrypted server response containing original text and timestamp.",
    )


class HealthResponse(BaseModel):
    status: str
    rsaKeyPairsCount: int
    activeSessionsCount: int


def create_app(initial_key_count: int = INITIAL_RSA_KEY_PAIRS) -> FastAPI:
    rsa_service = RsaService()
    aes_service = AesService()
    key_store = InMemoryKeyStore(rsa_service)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        key_store.initialize_rsa_pool(initial_key_count)
        yield

    application = FastAPI(
        title="Encrypted Communication Channel API",
        description=(
            "Web API for Lab Work #6 (Kharkiv National University). "
            "Supports RSA key generation/retrieval and hybrid RSA+AES encrypted messaging "
            "with in-memory storage."
        ),
        version="1.0.0",
        lifespan=lifespan,
    )

    # Expose services on app.state for inspection in tests
    application.state.rsa_service = rsa_service
    application.state.aes_service = aes_service
    application.state.key_store = key_store

    @application.get("/health", response_model=HealthResponse, tags=["System"])
    def health_check() -> HealthResponse:
        return HealthResponse(
            status="healthy",
            rsaKeyPairsCount=key_store.rsa_key_count(),
            activeSessionsCount=key_store.session_count(),
        )

    @application.post(
        "/api/crypto-keys/generate/rsa-keys",
        response_model=GenerateRsaResponse,
        status_code=status.HTTP_200_OK,
        tags=["Crypto Keys (RSA)"],
        responses={
            400: {"description": "Failed to generate RSA key pair."},
        },
    )
    def generate_rsa_keys() -> GenerateRsaResponse:
        try:
            rsa_keys = rsa_service.generate_crypto_keys()
            key_id = key_store.add_rsa_key_pair(rsa_keys)
            return GenerateRsaResponse(id=key_id)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Failed to generate RSA key pair: {exc}",
            ) from exc

    @application.get(
        "/api/crypto-keys/rsa-public-key/random",
        response_class=PlainTextResponse,
        tags=["Crypto Keys (RSA)"],
        responses={
            200: {
                "description": "Base64-encoded public key. Header `x-rsa-id` contains the key pair ID.",
                "content": {"text/plain": {"example": "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A..."}},
            },
            404: {"description": "No RSA key pairs available in server memory."},
        },
    )
    def get_random_rsa_public_key(response: Response) -> str:
        result = key_store.get_random_rsa_key_pair()
        if result is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="No RSA key pairs are currently stored on the server.",
            )
        key_id, rsa_keys = result
        response.headers["x-rsa-id"] = str(key_id)
        return rsa_keys.public_key

    @application.get(
        "/api/crypto-keys/rsa-public-key/{key_id}",
        response_class=PlainTextResponse,
        tags=["Crypto Keys (RSA)"],
        responses={
            200: {
                "description": "Base64-encoded public key for the specified integer ID.",
                "content": {"text/plain": {"example": "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A..."}},
            },
            404: {"description": "RSA key pair with the specified ID was not found."},
        },
    )
    def get_rsa_public_key_by_id(key_id: int, response: Response) -> str:
        rsa_keys = key_store.get_rsa_key_pair(key_id)
        if rsa_keys is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"RSA key pair with id={key_id} not found.",
            )
        response.headers["x-rsa-id"] = str(key_id)
        return rsa_keys.public_key

    @application.post(
        "/api/secure-channel/handshake",
        response_model=HandshakeResponse,
        tags=["Secure Channel"],
        responses={
            400: {"description": "Missing/invalid header or malformed encrypted payload."},
            404: {"description": "RSA key pair referenced by `x-rsa-id` was not found."},
        },
    )
    def secure_handshake(
        body: HandshakeRequest,
        x_rsa_id: Optional[str] = Header(default=None, alias="x-rsa-id"),
    ) -> HandshakeResponse:
        if not x_rsa_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Missing required header: x-rsa-id",
            )
        try:
            rsa_id = int(x_rsa_id)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Header x-rsa-id must be an integer.",
            ) from exc

        rsa_keys = key_store.get_rsa_key_pair(rsa_id)
        if rsa_keys is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"RSA key pair with id={rsa_id} not found.",
            )

        try:
            decrypted_json = rsa_service.decrypt(rsa_keys.private_key, body.encryptedPayload)
            payload = json.loads(decrypted_json)
            session_id = str(payload["sessionId"]).strip()
            aes_key_b64 = str(payload["key"]).strip()
            aes_iv_b64 = str(payload["iv"]).strip()
            if not session_id or not aes_key_b64 or not aes_iv_b64:
                raise ValueError("sessionId, key, and iv must all be non-empty.")
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Failed to decrypt or parse handshake payload: {exc}",
            ) from exc

        key_store.save_session_key(session_id, AesKey(key=aes_key_b64, iv=aes_iv_b64))
        return HandshakeResponse(
            status="ok",
            sessionId=session_id,
            message="Session key received and stored securely.",
        )

    @application.post(
        "/api/secure-channel/message",
        response_model=EncryptedMessageResponse,
        tags=["Secure Channel"],
        responses={
            400: {"description": "Missing header or failed to decrypt client message."},
            404: {"description": "Session referenced by `x-session-id` was not found."},
        },
    )
    def exchange_encrypted_message(
        body: EncryptedMessageRequest,
        response: Response,
        x_session_id: Optional[str] = Header(default=None, alias="x-session-id"),
    ) -> EncryptedMessageResponse:
        """Decrypt client message via AES, append receipt timestamp, and return encrypted reply."""
        if not x_session_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Missing required header: x-session-id",
            )

        aes_key = key_store.get_session_key(x_session_id)
        if aes_key is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Session '{x_session_id}' not found. Perform handshake first.",
            )

        try:
            plain_message = aes_service.decrypt(aes_key, body.cipherText)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Failed to decrypt message for session '{x_session_id}': {exc}",
            ) from exc

        received_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        modified_message = f"{plain_message}. Received: {received_at}"
        encrypted_reply = aes_service.encrypt(aes_key, modified_message)

        response.headers["x-session-id"] = x_session_id
        return EncryptedMessageResponse(cipherText=encrypted_reply)

    return application


app = create_app()
