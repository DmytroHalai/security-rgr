import logging

from tls_sim.crypto.asymmetric import RsaPublicKey
from tls_sim.pki.authority import CertificateAuthority
from tls_sim.pki.certificate import Certificate
from tls_sim.pki.messages import IssueRequest, IssueResponse, VerifyRequest, VerifyResponse
from tls_sim.protocol.messages import Message

log = logging.getLogger(__name__)


class CertificateAuthorityService:
    """Transport-independent request handling, shared by the TCP server and the network node."""

    def __init__(self, authority: CertificateAuthority):
        self.authority = authority

    def respond(self, request: Message) -> Message:
        match request:
            case IssueRequest(subject=subject, public_key=public_key):
                certificate = self.authority.issue(subject.decode(), RsaPublicKey.from_pem(public_key))
                log.info("issued %s", certificate)
                return IssueResponse(certificate.to_pem())
            case VerifyRequest(certificate=pem):
                certificate = Certificate.from_pem(pem)
                verdict = self.authority.verify(certificate)
                log.info("verified %s: %s", certificate, verdict.reason)
                return VerifyResponse.from_verdict(verdict)
        raise ValueError(f"unsupported request {type(request).__name__}")
