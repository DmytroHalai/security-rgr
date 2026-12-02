import socket
import sys

from tls_sim.chat.chat import Chat
from tls_sim.chat.cli import DOWNLOADS, configure_logging, parse_args
from tls_sim.transport.channel import SecureChannel
from tls_sim.transport.framing import FramedSocket


def main() -> None:
    args = parse_args("TLS handshake simulation: chat client")
    configure_logging("client")
    connection = socket.create_connection((args.host, args.port))
    channel = SecureChannel.connect(FramedSocket(connection))
    Chat(channel, "server", DOWNLOADS / "client").run(sys.stdin)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
