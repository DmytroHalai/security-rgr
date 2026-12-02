import struct
from dataclasses import astuple, dataclass
from typing import ClassVar

_LENGTH = struct.Struct(">I")
_PREVIEW_BYTES = 8


def _preview(value: bytes) -> str:
    return f"{value[:_PREVIEW_BYTES].hex()}..({len(value)} B)"


class Message:
    """Binary format: 1-byte type, then each bytes field prefixed with its 4-byte length."""

    TYPE: ClassVar[int]
    _registry: ClassVar[dict[int, type["Message"]]] = {}

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        Message._registry[cls.TYPE] = cls

    def describe(self) -> str:
        parts = ", ".join(f"{name}={_preview(value)}" for name, value in vars(self).items())
        return f"{type(self).__name__}({parts})"

    def to_bytes(self) -> bytes:
        fields = b"".join(_LENGTH.pack(len(value)) + value for value in astuple(self))
        return bytes([self.TYPE]) + fields

    @staticmethod
    def from_bytes(data: bytes) -> "Message":
        cls = Message._registry[data[0]]
        fields, pos = [], 1
        while pos < len(data):
            (size,) = _LENGTH.unpack_from(data, pos)
            pos += _LENGTH.size
            fields.append(data[pos:pos + size])
            pos += size
        return cls(*fields)


@dataclass(frozen=True)
class ClientHello(Message):
    TYPE = 1
    random: bytes


@dataclass(frozen=True)
class ServerHello(Message):
    TYPE = 2
    random: bytes
    certificate: bytes


@dataclass(frozen=True)
class ClientKeyExchange(Message):
    TYPE = 3
    encrypted_premaster: bytes


@dataclass(frozen=True)
class Finished(Message):
    TYPE = 4
    payload: bytes


@dataclass(frozen=True)
class ApplicationData(Message):
    TYPE = 5
    payload: bytes
