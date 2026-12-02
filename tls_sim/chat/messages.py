from dataclasses import dataclass

from tls_sim.protocol.messages import Message


@dataclass(frozen=True)
class ChatText(Message):
    TYPE = 10
    text: bytes


@dataclass(frozen=True)
class FileTransfer(Message):
    TYPE = 11
    name: bytes
    content: bytes
