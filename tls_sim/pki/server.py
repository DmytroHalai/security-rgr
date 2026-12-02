import logging
import socketserver

from tls_sim.cli import base_parser, configure_logging
from tls_sim.crypto.asymmetric import RsaPublicKey
from tls_sim.pki import CA_PORT
from tls_sim.pki.authority import CertificateAuthority
from tls_sim.pki.certificate import Certificate
from tls_sim.pki.messages import IssueRequest, IssueResponse, VerifyRequest, VerifyResponse
from tls_sim.protocol.messages import Message
from tls_sim.transport.framing import FramedSocket

log = logging.getLogger(__name__)


class _RequestHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        framed = FramedSocket(self.request)
        framed.send(self.server.respond(framed.receive()))


class CertificateAuthorityServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address: tuple[str, int], authority: CertificateAuthority):
        super().__init__(address, _RequestHandler)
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


def main() -> None:
    args = base_parser("TLS handshake simulation: certificate authority", CA_PORT).parse_args()
    configure_logging("ca")
    authority = CertificateAuthority("RGR Root CA")
    log.info("root certificate: %s", authority.root_certificate)
    with CertificateAuthorityServer((args.host, args.port), authority) as server:
        log.info("listening on %s:%d", args.host, args.port)
        server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
