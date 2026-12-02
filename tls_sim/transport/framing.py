import socket
import struct

from tls_sim.protocol.messages import Message

_LENGTH = struct.Struct(">I")


class FramedSocket:
    """Splits the TCP byte stream into length-prefixed messages."""

    def __init__(self, sock: socket.socket):
        self._sock = sock

    def send(self, message: Message) -> None:
        data = message.to_bytes()
        self._sock.sendall(_LENGTH.pack(len(data)) + data)

    def receive(self) -> Message:
        (size,) = _LENGTH.unpack(self._read_exact(_LENGTH.size))
        return Message.from_bytes(self._read_exact(size))

    def close(self) -> None:
        try:
            self._sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        self._sock.close()

    def _read_exact(self, size: int) -> bytes:
        buffer = bytearray()
        while len(buffer) < size:
            chunk = self._sock.recv(size - len(buffer))
            if not chunk:
                raise ConnectionError("connection closed by peer")
            buffer += chunk
        return bytes(buffer)
