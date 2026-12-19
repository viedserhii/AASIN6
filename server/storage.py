import random
import threading
from typing import Dict, Optional, Tuple

from shared_crypto import AesKey, IRsaService, RsaKeys


class InMemoryKeyStore:

    def __init__(self, rsa_service: IRsaService) -> None:
        self._rsa_service = rsa_service
        self._lock = threading.Lock()
        self._next_rsa_id: int = 1
        self._rsa_keys: Dict[int, RsaKeys] = {}
        self._sessions: Dict[str, AesKey] = {}

    def initialize_rsa_pool(self, count: int = 10) -> None:
        """Generate and store `count` RSA key pairs on server startup."""
        with self._lock:
            if self._rsa_keys:
                return
            for _ in range(count):
                key_id = self._next_rsa_id
                self._next_rsa_id += 1
                self._rsa_keys[key_id] = self._rsa_service.generate_crypto_keys()

    def add_rsa_key_pair(self, keys: RsaKeys) -> int:
        with self._lock:
            key_id = self._next_rsa_id
            self._next_rsa_id += 1
            self._rsa_keys[key_id] = keys
            return key_id

    def get_rsa_key_pair(self, key_id: int) -> Optional[RsaKeys]:
        with self._lock:
            return self._rsa_keys.get(key_id)

    def get_random_rsa_key_pair(self) -> Optional[Tuple[int, RsaKeys]]:
        with self._lock:
            if not self._rsa_keys:
                return None
            key_id = random.choice(list(self._rsa_keys.keys()))
            return key_id, self._rsa_keys[key_id]

    def rsa_key_count(self) -> int:
        with self._lock:
            return len(self._rsa_keys)

    def save_session_key(self, session_id: str, aes_key: AesKey) -> None:
        with self._lock:
            self._sessions[session_id] = aes_key

    def get_session_key(self, session_id: str) -> Optional[AesKey]:
        with self._lock:
            return self._sessions.get(session_id)

    def session_count(self) -> int:
        with self._lock:
            return len(self._sessions)
