import logging
import socketserver

from tls_sim.cli import base_parser, configure_logging
from tls_sim.pki import CA_PORT
from tls_sim.pki.authority import CertificateAuthority
from tls_sim.pki.service import CertificateAuthorityService
from tls_sim.transport.framing import FramedSocket

log = logging.getLogger(__name__)


class _RequestHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        framed = FramedSocket(self.request)
        framed.send(self.server.service.respond(framed.receive()))


class CertificateAuthorityServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address: tuple[str, int], authority: CertificateAuthority):
        super().__init__(address, _RequestHandler)
        self.service = CertificateAuthorityService(authority)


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
