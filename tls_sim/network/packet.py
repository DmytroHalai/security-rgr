from dataclasses import dataclass


@dataclass(frozen=True)
class Address:
    host: str
    port: int

    def __str__(self) -> str:
        return f"{self.host}:{self.port}"


@dataclass(frozen=True)
class Packet:
    HEADER_SIZE = 16

    source: Address
    destination: Address
    message_id: int
    index: int
    count: int
    payload: bytes

    @property
    def size(self) -> int:
        return self.HEADER_SIZE + len(self.payload)

    @property
    def flow(self) -> str:
        return f"{self.source}->{self.destination}"


def fragment(data: bytes, source: Address, destination: Address, message_id: int, mtu: int) -> list[Packet]:
    chunk = mtu - Packet.HEADER_SIZE
    if chunk <= 0:
        raise ValueError(f"MTU {mtu} is smaller than packet header")
    chunks = [data[i:i + chunk] for i in range(0, len(data), chunk)] or [b""]
    return [Packet(source, destination, message_id, i, len(chunks), part) for i, part in enumerate(chunks)]


class Reassembler:
    def __init__(self):
        self._pending: dict[tuple[Address, int], dict[int, bytes]] = {}

    def add(self, packet: Packet) -> bytes | None:
        key = (packet.source, packet.message_id)
        parts = self._pending.setdefault(key, {})
        parts[packet.index] = packet.payload
        if len(parts) < packet.count:
            return None
        del self._pending[key]
        return b"".join(parts[i] for i in range(packet.count))
