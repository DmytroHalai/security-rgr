import socket
import sys

from tls_sim.chat import CHAT_PORT
from tls_sim.chat.chat import Chat
from tls_sim.cli import OUTPUT_DIR, base_parser, configure_logging
from tls_sim.transport.channel import SecureChannel
from tls_sim.transport.framing import FramedSocket


def main() -> None:
    args = base_parser("TLS handshake simulation: chat client", CHAT_PORT).parse_args()
    configure_logging("client")
    connection = socket.create_connection((args.host, args.port))
    channel = SecureChannel.connect(FramedSocket(connection))
    Chat(channel, "server", OUTPUT_DIR / "downloads" / "client").run(sys.stdin)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
