import logging
from typing import Callable, Generator

from tls_sim.crypto.asymmetric import RsaKeyPair
from tls_sim.network.ca import NetworkCaClient
from tls_sim.network.nodes import Host, Socket
from tls_sim.network.packet import Address
from tls_sim.pki.identity import Identity
from tls_sim.protocol.handshake import M, ClientHandshake, ServerHandshake, expect
from tls_sim.protocol.messages import (
    ApplicationData, ClientHello, ClientKeyExchange, Finished, Message, ServerHello,
)
from tls_sim.protocol.session import SecureSession

log = logging.getLogger(__name__)

TLS_PORT = 443


class NetworkSession:
    def __init__(self, socket: Socket, peer: Address, session: SecureSession):
        self._socket = socket
        self._session = session
        self.peer = peer

    def send(self, data: bytes) -> None:
        self._socket.send(self.peer, ApplicationData(self._session.encrypt(data)))

    def receive(self) -> Generator:
        datagram = yield self._socket.receive()
        return self._session.decrypt(expect(datagram.message, ApplicationData).payload)

    def close(self) -> None:
        self._socket.close()


class TlsNode:
    """TLS endpoint on a simulated host; generator methods are SimPy sub-processes."""

    def __init__(self, host: Host, ca: Address):
        self.host = host
        self.identity: Identity | None = None
        self._ca = NetworkCaClient(host, ca)

    def enroll(self) -> Generator:
        key_pair = RsaKeyPair.generate()
        certificate = yield from self._ca.issue(self.host.name, key_pair.public_key)
        self.identity = Identity(key_pair, certificate)
        self._trace("certificate received: %s", certificate)

    def listen(self, on_session: Callable[[NetworkSession], Generator], port: int = TLS_PORT) -> None:
        self.host.env.process(self._accept_loop(self.host.open(port), on_session))

    def connect(self, server: Address) -> Generator:
        socket = self.host.open()
        handshake = ClientHandshake(server.host)
        self._send(socket, server, handshake.start())
        peer, server_hello = yield from self._receive(socket, ServerHello)
        certificate = handshake.on_server_hello(server_hello)
        verdict = yield from self._ca.verify(certificate)
        for message in handshake.on_verdict(verdict):
            self._send(socket, peer, message)
        _, finished = yield from self._receive(socket, Finished)
        handshake.on_finished(finished)
        self._trace("handshake with %s complete", peer)
        return NetworkSession(socket, peer, handshake.session)

    def _accept_loop(self, listener: Socket, on_session: Callable[[NetworkSession], Generator]):
        while True:
            datagram = yield listener.receive()
            if isinstance(datagram.message, ClientHello):
                self.host.env.process(self._serve(datagram.source, datagram.message, on_session))

    def _serve(self, peer: Address, hello: ClientHello, on_session: Callable[[NetworkSession], Generator]):
        socket = self.host.open()
        handshake = ServerHandshake(self.identity)
        self._trace("<- %s from %s", hello.describe(), peer)
        self._send(socket, peer, handshake.on_client_hello(hello))
        _, key_exchange = yield from self._receive(socket, ClientKeyExchange)
        handshake.on_key_exchange(key_exchange)
        _, finished = yield from self._receive(socket, Finished)
        self._send(socket, peer, handshake.on_finished(finished))
        self._trace("handshake with %s complete", peer)
        yield from on_session(NetworkSession(socket, peer, handshake.session))

    def _send(self, socket: Socket, destination: Address, message: Message) -> None:
        self._trace("-> %s to %s", message.describe(), destination)
        socket.send(destination, message)

    def _receive(self, socket: Socket, expected: type[M]) -> Generator:
        datagram = yield socket.receive()
        self._trace("<- %s from %s", datagram.message.describe(), datagram.source)
        return datagram.source, expect(datagram.message, expected)

    def _trace(self, text: str, *args) -> None:
        log.info(f"%9.3f ms  %-4s {text}", self.host.env.now * 1000, self.host.name, *args)
