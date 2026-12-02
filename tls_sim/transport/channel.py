import logging
from typing import TypeVar

from tls_sim.pki.authority import CertificateVerifier
from tls_sim.pki.identity import Identity
from tls_sim.protocol.handshake import ClientHandshake, HandshakeError, ServerHandshake
from tls_sim.protocol.messages import (
    ApplicationData, ClientHello, ClientKeyExchange, Finished, Message, ServerHello,
)
from tls_sim.protocol.session import SecureSession
from tls_sim.transport.framing import FramedSocket

log = logging.getLogger(__name__)

M = TypeVar("M", bound=Message)


class SecureChannel:
    def __init__(self, framed: FramedSocket, session: SecureSession):
        self._framed = framed
        self._session = session

    @classmethod
    def connect(cls, framed: FramedSocket, verifier: CertificateVerifier, server_name: str) -> "SecureChannel":
        handshake = ClientHandshake(server_name)
        _send(framed, handshake.start())
        certificate = handshake.on_server_hello(_receive(framed, ServerHello))
        for message in handshake.on_verdict(verifier.verify(certificate)):
            _send(framed, message)
        handshake.on_finished(_receive(framed, Finished))
        log.info("handshake complete, secure channel established")
        return cls(framed, handshake.session)

    @classmethod
    def accept(cls, framed: FramedSocket, identity: Identity) -> "SecureChannel":
        handshake = ServerHandshake(identity)
        _send(framed, handshake.on_client_hello(_receive(framed, ClientHello)))
        handshake.on_key_exchange(_receive(framed, ClientKeyExchange))
        _send(framed, handshake.on_finished(_receive(framed, Finished)))
        log.info("handshake complete, secure channel established")
        return cls(framed, handshake.session)

    def send(self, data: bytes) -> None:
        _send(self._framed, ApplicationData(self._session.encrypt(data)))

    def receive(self) -> bytes:
        return self._session.decrypt(_receive(self._framed, ApplicationData).payload)

    def close(self) -> None:
        self._framed.close()


def _send(framed: FramedSocket, message: Message) -> None:
    log.info("-> %s", message.describe())
    framed.send(message)


def _receive(framed: FramedSocket, expected: type[M]) -> M:
    message = framed.receive()
    log.info("<- %s", message.describe())
    if not isinstance(message, expected):
        raise HandshakeError(f"expected {expected.__name__}, got {type(message).__name__}")
    return message
