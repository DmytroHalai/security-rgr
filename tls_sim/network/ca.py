from typing import Generator, TypeVar

from tls_sim.crypto.asymmetric import RsaPublicKey
from tls_sim.network.nodes import Host
from tls_sim.network.packet import Address
from tls_sim.pki import CA_PORT
from tls_sim.pki.authority import Verdict
from tls_sim.pki.certificate import Certificate
from tls_sim.pki.messages import IssueRequest, IssueResponse, VerifyRequest, VerifyResponse
from tls_sim.pki.service import CertificateAuthorityService
from tls_sim.protocol.messages import Message

R = TypeVar("R", bound=Message)


class CertificateAuthorityNode:
    def __init__(self, host: Host, service: CertificateAuthorityService, port: int = CA_PORT):
        self._socket = host.open(port)
        self._service = service
        host.env.process(self._serve())

    @property
    def address(self) -> Address:
        return self._socket.address

    def _serve(self):
        while True:
            datagram = yield self._socket.receive()
            self._socket.send(datagram.source, self._service.respond(datagram.message))


class NetworkCaClient:
    """Asks the CA node over the simulated network; methods are SimPy sub-processes (use `yield from`)."""

    def __init__(self, host: Host, ca: Address):
        self._host = host
        self._ca = ca

    def issue(self, subject: str, public_key: RsaPublicKey) -> Generator:
        response = yield from self._request(IssueRequest(subject.encode(), public_key.to_pem()), IssueResponse)
        return Certificate.from_pem(response.certificate)

    def verify(self, certificate: Certificate) -> Generator:
        response = yield from self._request(VerifyRequest(certificate.to_pem()), VerifyResponse)
        return response.to_verdict()

    def _request(self, request: Message, expected: type[R]) -> Generator:
        socket = self._host.open()
        try:
            socket.send(self._ca, request)
            datagram = yield socket.receive()
        finally:
            socket.close()
        if not isinstance(datagram.message, expected):
            raise ConnectionError(f"unexpected CA response {type(datagram.message).__name__}")
        return datagram.message
