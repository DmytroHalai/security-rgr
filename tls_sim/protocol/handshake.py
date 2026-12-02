import hashlib
import hmac
import logging
import os
from typing import TypeVar

from cryptography.exceptions import InvalidTag

from tls_sim.crypto.kdf import SessionKeys, prf
from tls_sim.pki.authority import Verdict
from tls_sim.pki.certificate import Certificate
from tls_sim.pki.identity import Identity
from tls_sim.protocol.messages import ClientHello, ClientKeyExchange, Finished, Message, ServerHello
from tls_sim.protocol.session import SecureSession

log = logging.getLogger(__name__)

RANDOM_SIZE = 32
PREMASTER_SIZE = 48
VERIFY_DATA_SIZE = 12
READY = b"ready"


M = TypeVar("M", bound=Message)


class HandshakeError(Exception):
    pass


def expect(message: Message, expected: type[M]) -> M:
    if not isinstance(message, expected):
        raise HandshakeError(f"expected {expected.__name__}, got {type(message).__name__}")
    return message


class Transcript:
    def __init__(self):
        self._hash = hashlib.sha256()

    def add(self, message: Message) -> Message:
        self._hash.update(message.to_bytes())
        return message

    def digest(self) -> bytes:
        return self._hash.copy().digest()


class _Handshake:
    OWN_LABEL: bytes
    PEER_LABEL: bytes

    def __init__(self):
        self._random = os.urandom(RANDOM_SIZE)
        self._transcript = Transcript()
        self._keys: SessionKeys | None = None
        self._session: SecureSession | None = None
        self._complete = False

    @property
    def session(self) -> SecureSession:
        if not self._complete:
            raise HandshakeError("handshake is not complete")
        return self._session

    def _ready_message(self, label: bytes) -> bytes:
        verify_data = prf(self._keys.master_secret, label, self._transcript.digest(), VERIFY_DATA_SIZE)
        return READY + verify_data

    def _own_finished(self) -> Finished:
        return self._transcript.add(Finished(self._session.encrypt(self._ready_message(self.OWN_LABEL))))

    def _verify_peer_finished(self, message: Finished) -> None:
        expected = self._ready_message(self.PEER_LABEL)
        try:
            received = self._session.decrypt(message.payload)
        except InvalidTag as error:
            raise HandshakeError("cannot decrypt peer Finished") from error
        if not hmac.compare_digest(received, expected):
            raise HandshakeError("peer Finished does not match transcript")
        self._transcript.add(message)


class ClientHandshake(_Handshake):
    OWN_LABEL = b"client finished"
    PEER_LABEL = b"server finished"

    def __init__(self, server_name: str):
        super().__init__()
        self._server_name = server_name
        self._server_random = b""
        self._certificate: Certificate | None = None

    def start(self) -> ClientHello:
        return self._transcript.add(ClientHello(self._random))

    def on_server_hello(self, hello: ServerHello) -> Certificate:
        self._transcript.add(hello)
        self._server_random = hello.random
        self._certificate = self._parse_certificate(hello.certificate)
        return self._certificate

    def on_verdict(self, verdict: Verdict) -> list[Message]:
        if not verdict.valid:
            raise HandshakeError(f"server certificate rejected: {verdict.reason}")
        log.info("server certificate verified: %s", self._certificate)
        premaster = os.urandom(PREMASTER_SIZE)
        key_exchange = self._transcript.add(ClientKeyExchange(self._certificate.public_key.encrypt(premaster)))
        self._keys = SessionKeys.derive(premaster, self._random, self._server_random)
        self._session = SecureSession.for_client(self._keys)
        return [key_exchange, self._own_finished()]

    def on_finished(self, message: Finished) -> None:
        self._verify_peer_finished(message)
        self._complete = True

    def _parse_certificate(self, pem: bytes) -> Certificate:
        try:
            certificate = Certificate.from_pem(pem)
        except ValueError as error:
            raise HandshakeError("malformed server certificate") from error
        if certificate.subject != self._server_name:
            raise HandshakeError(f"certificate is issued to {certificate.subject}, expected {self._server_name}")
        return certificate


class ServerHandshake(_Handshake):
    OWN_LABEL = b"server finished"
    PEER_LABEL = b"client finished"

    def __init__(self, identity: Identity):
        super().__init__()
        self._identity = identity
        self._client_random = b""

    def on_client_hello(self, hello: ClientHello) -> ServerHello:
        self._transcript.add(hello)
        self._client_random = hello.random
        return self._transcript.add(ServerHello(self._random, self._identity.certificate.to_pem()))

    def on_key_exchange(self, message: ClientKeyExchange) -> None:
        self._transcript.add(message)
        try:
            premaster = self._identity.key_pair.decrypt(message.encrypted_premaster)
        except ValueError as error:
            raise HandshakeError("cannot decrypt premaster") from error
        self._keys = SessionKeys.derive(premaster, self._client_random, self._random)
        self._session = SecureSession.for_server(self._keys)

    def on_finished(self, message: Finished) -> Finished:
        self._verify_peer_finished(message)
        self._complete = True
        return self._own_finished()
