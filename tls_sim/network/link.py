from dataclasses import dataclass
from typing import Protocol

import simpy

from tls_sim.network.packet import Packet


@dataclass(frozen=True)
class LinkConfig:
    """Defaults follow IEEE 802.15.4: 127-byte frames at 250 kbit/s."""

    bandwidth: float = 250_000 / 8
    latency: float = 0.002
    mtu: int = 127


@dataclass
class LinkStats:
    packets: int = 0
    bytes: int = 0
    max_queue: int = 0


class Receiver(Protocol):
    def receive(self, packet: Packet) -> None: ...


class Link:
    """One direction of a channel: frames are transmitted one at a time, then propagate."""

    def __init__(self, env: simpy.Environment, config: LinkConfig, target: Receiver):
        self._env = env
        self._target = target
        self._queue = simpy.Store(env)
        self.config = config
        self.stats = LinkStats()
        env.process(self._transmit())

    def send(self, packet: Packet) -> None:
        if packet.size > self.config.mtu:
            raise ValueError(f"packet of {packet.size} B exceeds MTU {self.config.mtu} B")
        self._queue.put(packet)
        self.stats.max_queue = max(self.stats.max_queue, len(self._queue.items))

    def _transmit(self):
        while True:
            packet = yield self._queue.get()
            yield self._env.timeout(packet.size / self.config.bandwidth)
            self.stats.packets += 1
            self.stats.bytes += packet.size
            self._env.process(self._propagate(packet))

    def _propagate(self, packet: Packet):
        yield self._env.timeout(self.config.latency)
        self._target.receive(packet)
