from tls_sim.crypto.kdf import SessionKeys
from tls_sim.crypto.symmetric import AesGcmCipher


class SecureSession:
    def __init__(self, send_key: bytes, receive_key: bytes):
        self._sender = AesGcmCipher(send_key)
        self._receiver = AesGcmCipher(receive_key)

    @classmethod
    def for_client(cls, keys: SessionKeys) -> "SecureSession":
        return cls(keys.client_write_key, keys.server_write_key)

    @classmethod
    def for_server(cls, keys: SessionKeys) -> "SecureSession":
        return cls(keys.server_write_key, keys.client_write_key)

    def encrypt(self, data: bytes) -> bytes:
        return self._sender.encrypt(data)

    def decrypt(self, data: bytes) -> bytes:
        return self._receiver.decrypt(data)
