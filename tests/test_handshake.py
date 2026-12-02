import dataclasses
import os

import pytest

from tls_sim.crypto.asymmetric import RsaKeyPair
from tls_sim.crypto.kdf import SessionKeys
from tls_sim.protocol.handshake import ClientHandshake, HandshakeError, ServerHandshake
from tls_sim.protocol.messages import (
    ApplicationData, ClientHello, ClientKeyExchange, Finished, Message, ServerHello,
)
from tls_sim.protocol.session import SecureSession


@pytest.fixture(scope="module")
def server_keys():
    return RsaKeyPair.generate()


def wire(message):
    return Message.from_bytes(message.to_bytes())


@pytest.mark.parametrize("message", [
    ClientHello(os.urandom(32)),
    ServerHello(os.urandom(32), b"public key"),
    ClientKeyExchange(os.urandom(256)),
    Finished(b""),
    ApplicationData(b"hello"),
])
def test_message_serialization_roundtrip(message):
    assert wire(message) == message


def test_session_directions_are_mirrored():
    keys = SessionKeys.derive(os.urandom(48), os.urandom(32), os.urandom(32))
    client, server = SecureSession.for_client(keys), SecureSession.for_server(keys)
    assert server.decrypt(client.encrypt(b"to server")) == b"to server"
    assert client.decrypt(server.encrypt(b"to client")) == b"to client"


def test_full_handshake_establishes_shared_session(server_keys):
    client, server = ClientHandshake(), ServerHandshake(server_keys)
    server_hello = server.on_client_hello(wire(client.start()))
    key_exchange, client_finished = client.on_server_hello(wire(server_hello))
    server.on_key_exchange(wire(key_exchange))
    client.on_finished(wire(server.on_finished(wire(client_finished))))

    assert server.session.decrypt(client.session.encrypt(b"ping")) == b"ping"
    assert client.session.decrypt(server.session.encrypt(b"pong")) == b"pong"


def test_tampered_server_hello_is_detected(server_keys):
    client, server = ClientHandshake(), ServerHandshake(server_keys)
    server_hello = server.on_client_hello(client.start())
    forged = dataclasses.replace(server_hello, random=os.urandom(32))
    key_exchange, client_finished = client.on_server_hello(forged)
    server.on_key_exchange(key_exchange)
    with pytest.raises(HandshakeError):
        server.on_finished(client_finished)


def test_substituted_server_key_is_detected(server_keys):
    client, server = ClientHandshake(), ServerHandshake(server_keys)
    server_hello = server.on_client_hello(client.start())
    attacker_key = RsaKeyPair.generate().public_key.to_pem()
    forged = dataclasses.replace(server_hello, public_key=attacker_key)
    key_exchange, _ = client.on_server_hello(forged)
    with pytest.raises(HandshakeError):
        server.on_key_exchange(key_exchange)


def test_session_unavailable_before_handshake_completes(server_keys):
    with pytest.raises(HandshakeError):
        _ = ClientHandshake().session
