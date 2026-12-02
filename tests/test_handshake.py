import dataclasses
import os

import pytest

from tls_sim.crypto.kdf import SessionKeys
from tls_sim.pki.authority import CertificateAuthority
from tls_sim.pki.identity import Identity
from tls_sim.protocol.handshake import ClientHandshake, HandshakeError, ServerHandshake
from tls_sim.protocol.messages import (
    ApplicationData, ClientHello, ClientKeyExchange, Finished, Message, ServerHello,
)
from tls_sim.protocol.session import SecureSession


@pytest.fixture(scope="module")
def authority():
    return CertificateAuthority("Test Root CA")


@pytest.fixture(scope="module")
def identity(authority):
    return Identity.issued_by(authority, "server")


def wire(message):
    return Message.from_bytes(message.to_bytes())


def run_handshake(client, server, verifier):
    server_hello = server.on_client_hello(wire(client.start()))
    certificate = client.on_server_hello(wire(server_hello))
    key_exchange, client_finished = client.on_verdict(verifier.verify(certificate))
    server.on_key_exchange(wire(key_exchange))
    client.on_finished(wire(server.on_finished(wire(client_finished))))


@pytest.mark.parametrize("message", [
    ClientHello(os.urandom(32)),
    ServerHello(os.urandom(32), b"certificate"),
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


def test_full_handshake_establishes_shared_session(authority, identity):
    client, server = ClientHandshake("server"), ServerHandshake(identity)
    run_handshake(client, server, authority)

    assert server.session.decrypt(client.session.encrypt(b"ping")) == b"ping"
    assert client.session.decrypt(server.session.encrypt(b"pong")) == b"pong"


def test_tampered_server_hello_is_detected(authority, identity):
    client, server = ClientHandshake("server"), ServerHandshake(identity)
    server_hello = server.on_client_hello(client.start())
    forged = dataclasses.replace(server_hello, random=os.urandom(32))
    key_exchange, client_finished = client.on_verdict(authority.verify(client.on_server_hello(forged)))
    server.on_key_exchange(key_exchange)
    with pytest.raises(HandshakeError):
        server.on_finished(client_finished)


def test_certificate_from_foreign_authority_is_rejected(authority):
    impostor = Identity.issued_by(CertificateAuthority("Test Root CA"), "server")
    with pytest.raises(HandshakeError, match="rejected"):
        run_handshake(ClientHandshake("server"), ServerHandshake(impostor), authority)


def test_certificate_for_another_name_is_rejected(authority):
    other = Identity.issued_by(authority, "other")
    with pytest.raises(HandshakeError, match="issued to other"):
        run_handshake(ClientHandshake("server"), ServerHandshake(other), authority)


def test_revoked_certificate_is_rejected(authority):
    revoked = Identity.issued_by(authority, "server")
    authority.revoke(revoked.certificate)
    with pytest.raises(HandshakeError, match="revoked"):
        run_handshake(ClientHandshake("server"), ServerHandshake(revoked), authority)


def test_undecryptable_premaster_is_rejected(identity):
    server = ServerHandshake(identity)
    server.on_client_hello(ClientHello(os.urandom(32)))
    with pytest.raises(HandshakeError):
        server.on_key_exchange(ClientKeyExchange(os.urandom(256)))


def test_session_unavailable_before_handshake_completes(authority):
    with pytest.raises(HandshakeError):
        _ = ClientHandshake("server").session
