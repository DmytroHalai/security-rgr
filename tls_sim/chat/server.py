import socket
import sys

from tls_sim.chat import CHAT_PORT
from tls_sim.chat.chat import Chat
from tls_sim.cli import OUTPUT_DIR, base_parser, configure_logging
from tls_sim.crypto.asymmetric import RsaKeyPair
from tls_sim.transport.channel import SecureChannel
from tls_sim.transport.framing import FramedSocket


def main() -> None:
    args = base_parser("TLS handshake simulation: chat server", CHAT_PORT).parse_args()
    configure_logging("server")
    key_pair = RsaKeyPair.generate()
    with socket.create_server((args.host, args.port)) as listener:
        print(f"listening on {args.host}:{args.port}")
        connection, address = listener.accept()
    print(f"client connected from {address[0]}:{address[1]}")
    channel = SecureChannel.accept(FramedSocket(connection), key_pair)
    Chat(channel, "client", OUTPUT_DIR / "downloads" / "server").run(sys.stdin)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
