import threading
from pathlib import Path
from typing import Callable, Iterable

from tls_sim.chat.messages import ChatText, FileTransfer
from tls_sim.protocol.messages import Message
from tls_sim.transport.channel import SecureChannel


class Chat:
    FILE_COMMAND = "/file "

    def __init__(self, channel: SecureChannel, peer_name: str, downloads: Path,
                 output: Callable[[str], None] = print):
        self._channel = channel
        self._peer_name = peer_name
        self._downloads = downloads
        self._output = output

    def run(self, lines: Iterable[str]) -> None:
        receiver = threading.Thread(target=self.receive_forever, daemon=True)
        receiver.start()
        for line in lines:
            try:
                self.send_line(line.rstrip("\n"))
            except FileNotFoundError as error:
                self._output(f"file not found: {error.filename}")
        self._channel.close()

    def send_line(self, line: str) -> None:
        if line.startswith(self.FILE_COMMAND):
            self.send_file(Path(line.removeprefix(self.FILE_COMMAND).strip()))
        else:
            self.send_text(line)

    def send_text(self, text: str) -> None:
        self._channel.send(ChatText(text.encode()).to_bytes())

    def send_file(self, path: Path) -> None:
        self._channel.send(FileTransfer(path.name.encode(), path.read_bytes()).to_bytes())
        self._output(f"sent file {path.name} ({path.stat().st_size} B)")

    def receive_forever(self) -> None:
        try:
            while True:
                self._handle(Message.from_bytes(self._channel.receive()))
        except OSError:
            self._output(f"{self._peer_name} disconnected")

    def _handle(self, message: Message) -> None:
        match message:
            case ChatText(text=text):
                self._output(f"{self._peer_name}: {text.decode()}")
            case FileTransfer(name=name, content=content):
                self._save_file(name.decode(), content)

    def _save_file(self, name: str, content: bytes) -> None:
        target = self._downloads / Path(name).name
        self._downloads.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        self._output(f"received file {target} ({len(content)} B)")
