import hashlib
import hmac
import os

from cryptography.exceptions import InvalidTag

from tls_sim.crypto.asymmetric import RsaKeyPair, RsaPublicKey
from tls_sim.crypto.kdf import SessionKeys, prf
from tls_sim.protocol.messages import ClientHello, ClientKeyExchange, Finished, Message, ServerHello
from tls_sim.protocol.session import SecureSession

RANDOM_SIZE = 32
PREMASTER_SIZE = 48
VERIFY_DATA_SIZE = 12
READY = b"ready"


class HandshakeError(Exception):
    pass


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

    def start(self) -> ClientHello:
        return self._transcript.add(ClientHello(self._random))

    def on_server_hello(self, hello: ServerHello) -> list[Message]:
        self._transcript.add(hello)
        premaster = os.urandom(PREMASTER_SIZE)
        server_key = RsaPublicKey.from_pem(hello.public_key)
        key_exchange = self._transcript.add(ClientKeyExchange(server_key.encrypt(premaster)))
        self._keys = SessionKeys.derive(premaster, self._random, hello.random)
        self._session = SecureSession.for_client(self._keys)
        return [key_exchange, self._own_finished()]

    def on_finished(self, message: Finished) -> None:
        self._verify_peer_finished(message)
        self._complete = True


class ServerHandshake(_Handshake):
    OWN_LABEL = b"server finished"
    PEER_LABEL = b"client finished"

    def __init__(self, key_pair: RsaKeyPair):
        super().__init__()
        self._key_pair = key_pair
        self._client_random = b""

    def on_client_hello(self, hello: ClientHello) -> ServerHello:
        self._transcript.add(hello)
        self._client_random = hello.random
        return self._transcript.add(ServerHello(self._random, self._key_pair.public_key.to_pem()))

    def on_key_exchange(self, message: ClientKeyExchange) -> None:
        self._transcript.add(message)
        try:
            premaster = self._key_pair.decrypt(message.encrypted_premaster)
        except ValueError as error:
            raise HandshakeError("cannot decrypt premaster") from error
        self._keys = SessionKeys.derive(premaster, self._client_random, self._random)
        self._session = SecureSession.for_server(self._keys)

    def on_finished(self, message: Finished) -> Finished:
        self._verify_peer_finished(message)
        self._complete = True
        return self._own_finished()
