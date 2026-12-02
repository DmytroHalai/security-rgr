import socket
import threading

import pytest

from tls_sim.chat.chat import Chat
from tls_sim.chat.messages import FileTransfer
from tls_sim.pki.authority import CertificateAuthority
from tls_sim.pki.identity import Identity
from tls_sim.protocol.handshake import HandshakeError
from tls_sim.protocol.messages import ApplicationData, ClientHello
from tls_sim.transport.channel import SecureChannel
from tls_sim.transport.framing import FramedSocket


@pytest.fixture(scope="module")
def authority():
    return CertificateAuthority("Test Root CA")


@pytest.fixture(scope="module")
def identity(authority):
    return Identity.issued_by(authority, "server")


@pytest.fixture
def channels(authority, identity):
    """A client/server SecureChannel pair over a real localhost TCP connection."""
    with socket.create_server(("127.0.0.1", 0)) as listener:
        result = {}
        accept = threading.Thread(target=lambda: result.update(
            server=SecureChannel.accept(FramedSocket(listener.accept()[0]), identity)))
        accept.start()
        connection = socket.create_connection(listener.getsockname())
        client = SecureChannel.connect(FramedSocket(connection), authority, "server")
        accept.join()
    yield client, result["server"]
    client.close()
    result["server"].close()


def test_framing_preserves_message_boundaries():
    left, right = map(FramedSocket, socket.socketpair())
    left.send(ClientHello(b"r" * 32))
    left.send(ApplicationData(b"x" * 100_000))
    assert right.receive() == ClientHello(b"r" * 32)
    assert len(right.receive().payload) == 100_000


def test_framing_reports_closed_connection():
    left, right = map(FramedSocket, socket.socketpair())
    left.close()
    with pytest.raises(ConnectionError):
        right.receive()


def test_unexpected_message_aborts_handshake(identity):
    left, right = map(FramedSocket, socket.socketpair())
    left.send(ApplicationData(b"not a hello"))
    with pytest.raises(HandshakeError):
        SecureChannel.accept(right, identity)


def test_channel_transfers_data_both_ways(channels):
    client, server = channels
    client.send(b"ping")
    server.send(b"pong")
    assert server.receive() == b"ping"
    assert client.receive() == b"pong"


def test_chat_delivers_text_and_file(channels, tmp_path):
    client, server = channels
    source = tmp_path / "notes.txt"
    source.write_text("secret file")
    received = []
    server_chat = Chat(server, "client", tmp_path / "downloads", output=received.append)
    receiver = threading.Thread(target=server_chat.receive_forever)
    receiver.start()

    Chat(client, "server", tmp_path, output=lambda _: None).run(["hello", f"/file {source}"])
    receiver.join()

    assert received[0] == "client: hello"
    assert (tmp_path / "downloads" / "notes.txt").read_text() == "secret file"


def test_received_file_cannot_escape_downloads(channels, tmp_path):
    client, server = channels
    client.send(FileTransfer(b"../../evil.txt", b"x").to_bytes())
    client.close()
    Chat(server, "client", tmp_path / "downloads", output=lambda _: None).receive_forever()
    assert (tmp_path / "downloads" / "evil.txt").exists()
    assert not (tmp_path.parent / "evil.txt").exists()
