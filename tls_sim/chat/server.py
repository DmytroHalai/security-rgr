import logging
import socket
import sys

from tls_sim.chat import CHAT_PORT, CHAT_SERVER_NAME
from tls_sim.chat.chat import Chat
from tls_sim.cli import OUTPUT_DIR, add_ca_arguments, base_parser, configure_logging
from tls_sim.pki.client import CertificateAuthorityClient
from tls_sim.pki.identity import Identity
from tls_sim.transport.channel import SecureChannel
from tls_sim.transport.framing import FramedSocket

log = logging.getLogger(__name__)


def main() -> None:
    parser = base_parser("TLS handshake simulation: chat server", CHAT_PORT)
    add_ca_arguments(parser)
    parser.add_argument("--name", default=CHAT_SERVER_NAME)
    args = parser.parse_args()
    configure_logging("server")
    identity = Identity.issued_by(CertificateAuthorityClient((args.ca_host, args.ca_port)), args.name)
    log.info("certificate received: %s", identity.certificate)
    with socket.create_server((args.host, args.port)) as listener:
        print(f"listening on {args.host}:{args.port}")
        connection, address = listener.accept()
    print(f"client connected from {address[0]}:{address[1]}")
    channel = SecureChannel.accept(FramedSocket(connection), identity)
    Chat(channel, "client", OUTPUT_DIR / "downloads" / "server").run(sys.stdin)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
