import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class AesGcmCipher:
    NONCE_SIZE = 12

    def __init__(self, key: bytes):
        self._aead = AESGCM(key)

    def encrypt(self, plaintext: bytes, associated_data: bytes | None = None) -> bytes:
        nonce = os.urandom(self.NONCE_SIZE)
        return nonce + self._aead.encrypt(nonce, plaintext, associated_data)

    def decrypt(self, data: bytes, associated_data: bytes | None = None) -> bytes:
        nonce, ciphertext = data[:self.NONCE_SIZE], data[self.NONCE_SIZE:]
        return self._aead.decrypt(nonce, ciphertext, associated_data)
