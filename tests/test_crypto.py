import os

import pytest
from cryptography.exceptions import InvalidTag

from tls_sim.crypto.asymmetric import RsaKeyPair, RsaPublicKey
from tls_sim.crypto.kdf import SessionKeys, prf
from tls_sim.crypto.symmetric import AesGcmCipher


def test_rsa_roundtrip_through_pem():
    pair = RsaKeyPair.generate()
    public_key = RsaPublicKey.from_pem(pair.public_key.to_pem())
    assert pair.decrypt(public_key.encrypt(b"premaster")) == b"premaster"


def test_aes_gcm_roundtrip():
    cipher = AesGcmCipher(os.urandom(32))
    assert cipher.decrypt(cipher.encrypt(b"ready", b"header"), b"header") == b"ready"


def test_aes_gcm_detects_tampering():
    cipher = AesGcmCipher(os.urandom(32))
    data = bytearray(cipher.encrypt(b"ready"))
    data[-1] ^= 1
    with pytest.raises(InvalidTag):
        cipher.decrypt(bytes(data))


def test_aes_gcm_rejects_wrong_associated_data():
    cipher = AesGcmCipher(os.urandom(32))
    with pytest.raises(InvalidTag):
        cipher.decrypt(cipher.encrypt(b"ready", b"a -> b"), b"a -> c")


def test_prf_matches_known_vector():
    out = prf(
        bytes.fromhex("9bbe436ba940f017b17652849a71db35"),
        b"test label",
        bytes.fromhex("a0ba9f936cda311827a6f796ffd5198c"),
        16,
    )
    assert out.hex() == "e3f229ba727be17b8d122620557cd453"


def test_session_keys_are_deterministic_and_distinct():
    premaster, client_random, server_random = os.urandom(48), os.urandom(32), os.urandom(32)
    keys = SessionKeys.derive(premaster, client_random, server_random)
    assert keys == SessionKeys.derive(premaster, client_random, server_random)
    assert keys.client_write_key != keys.server_write_key
