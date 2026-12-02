import hashlib
import hmac
from dataclasses import dataclass

MASTER_SECRET_SIZE = 48
KEY_SIZE = 32


def prf(secret: bytes, label: bytes, seed: bytes, length: int) -> bytes:
    """TLS 1.2 PRF (RFC 5246, section 5) based on HMAC-SHA256."""
    seed = label + seed
    result, a = b"", seed
    while len(result) < length:
        a = hmac.digest(secret, a, hashlib.sha256)
        result += hmac.digest(secret, a + seed, hashlib.sha256)
    return result[:length]


@dataclass(frozen=True)
class SessionKeys:
    master_secret: bytes
    client_write_key: bytes
    server_write_key: bytes

    @classmethod
    def derive(cls, premaster: bytes, client_random: bytes, server_random: bytes) -> "SessionKeys":
        master = prf(premaster, b"master secret", client_random + server_random, MASTER_SECRET_SIZE)
        block = prf(master, b"key expansion", server_random + client_random, 2 * KEY_SIZE)
        return cls(master, block[:KEY_SIZE], block[KEY_SIZE:])
