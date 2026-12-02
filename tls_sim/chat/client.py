import socket
import sys

from tls_sim.chat import CHAT_PORT, CHAT_SERVER_NAME
from tls_sim.chat.chat import Chat
from tls_sim.cli import OUTPUT_DIR, add_ca_arguments, base_parser, configure_logging
from tls_sim.pki.client import CertificateAuthorityClient
from tls_sim.protocol.handshake import HandshakeError
from tls_sim.transport.channel import SecureChannel
from tls_sim.transport.framing import FramedSocket


def main() -> None:
    parser = base_parser("TLS handshake simulation: chat client", CHAT_PORT)
    add_ca_arguments(parser)
    parser.add_argument("--server-name", default=CHAT_SERVER_NAME)
    args = parser.parse_args()
    configure_logging("client")
    verifier = CertificateAuthorityClient((args.ca_host, args.ca_port))
    connection = socket.create_connection((args.host, args.port))
    try:
        channel = SecureChannel.connect(FramedSocket(connection), verifier, args.server_name)
    except HandshakeError as error:
        connection.close()
        sys.exit(f"handshake failed: {error}")
    Chat(channel, "server", OUTPUT_DIR / "downloads" / "client").run(sys.stdin)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
