import socket
from typing import TypeVar

from tls_sim.crypto.asymmetric import RsaPublicKey
from tls_sim.pki.authority import Verdict
from tls_sim.pki.certificate import Certificate
from tls_sim.pki.messages import IssueRequest, IssueResponse, VerifyRequest, VerifyResponse
from tls_sim.protocol.messages import Message
from tls_sim.transport.framing import FramedSocket

R = TypeVar("R", bound=Message)


class CertificateAuthorityClient:
    def __init__(self, address: tuple[str, int]):
        self._address = address

    def issue(self, subject: str, public_key: RsaPublicKey) -> Certificate:
        response = self._request(IssueRequest(subject.encode(), public_key.to_pem()), IssueResponse)
        return Certificate.from_pem(response.certificate)

    def verify(self, certificate: Certificate) -> Verdict:
        return self._request(VerifyRequest(certificate.to_pem()), VerifyResponse).to_verdict()

    def _request(self, request: Message, expected: type[R]) -> R:
        framed = FramedSocket(socket.create_connection(self._address))
        try:
            framed.send(request)
            response = framed.receive()
        finally:
            framed.close()
        if not isinstance(response, expected):
            raise ConnectionError(f"unexpected CA response {type(response).__name__}")
        return response
