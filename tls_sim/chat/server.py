import socket
import sys

from tls_sim.chat.chat import Chat
from tls_sim.chat.cli import DOWNLOADS, configure_logging, parse_args
from tls_sim.crypto.asymmetric import RsaKeyPair
from tls_sim.transport.channel import SecureChannel
from tls_sim.transport.framing import FramedSocket


def main() -> None:
    args = parse_args("TLS handshake simulation: chat server")
    configure_logging("server")
    key_pair = RsaKeyPair.generate()
    with socket.create_server((args.host, args.port)) as listener:
        print(f"listening on {args.host}:{args.port}")
        connection, address = listener.accept()
    print(f"client connected from {address[0]}:{address[1]}")
    channel = SecureChannel.accept(FramedSocket(connection), key_pair)
    Chat(channel, "client", DOWNLOADS / "server").run(sys.stdin)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
