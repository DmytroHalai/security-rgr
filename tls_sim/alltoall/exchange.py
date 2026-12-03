import os
from dataclasses import dataclass

from tls_sim.alltoall.schedules import Schedule
from tls_sim.network.fabric import SecureFatTree
from tls_sim.network.network import TrafficSummary
from tls_sim.network.packet import Address
from tls_sim.network.tls import TLS_PORT, NetworkSession


@dataclass(frozen=True)
class ExchangeReport:
    schedule: str
    rounds: int
    messages: int
    delivered: int
    correct: bool
    duration: float
    traffic: TrafficSummary


def personal_message(source: str, destination: str, size: int) -> bytes:
    header = f"{source}->{destination}:".encode()
    return header + os.urandom(max(0, size - len(header)))


class AllToAllExchange:
    """Every host sends its own message to every other host over a pairwise TLS session."""

    def __init__(self, fabric: SecureFatTree, schedule: Schedule, message_size: int = 256):
        self._fabric = fabric
        self._env = fabric.env
        self._schedule = schedule
        names = list(fabric.nodes)
        self._outbox = {(s, d): personal_message(s, d, message_size) for s in names for d in names if s != d}
        self._inbox: dict[tuple[str, str], bytes] = {}
        self._arrivals = {key: self._env.event() for key in self._outbox}

    def run(self) -> ExchangeReport:
        self._env.run(self._env.process(self._fabric.enroll_all()))
        for name, node in self._fabric.nodes.items():
            node.listen(lambda session, me=name: self._talk(session, me))
        self._fabric.network.reset_stats()
        started = self._env.now
        rounds = self._schedule.rounds(list(self._fabric.nodes))
        self._env.run(self._env.process(self._execute(rounds)))
        return ExchangeReport(
            schedule=self._schedule.name,
            rounds=len(rounds),
            messages=len(self._outbox),
            delivered=len(self._inbox),
            correct=self._inbox == self._outbox,
            duration=self._env.now - started,
            traffic=self._fabric.network.traffic(),
        )

    def _execute(self, rounds: list[list[tuple[str, str]]]):
        for pairs in rounds:
            yield self._env.all_of([self._env.process(self._exchange(client, server)) for client, server in pairs])

    def _exchange(self, client: str, server: str):
        session = yield from self._fabric.nodes[client].connect(Address(server, TLS_PORT))
        yield from self._talk(session, client)
        yield self._arrivals[(client, server)] & self._arrivals[(server, client)]

    def _talk(self, session: NetworkSession, me: str):
        peer = session.peer.host
        session.send(self._outbox[(me, peer)])
        data = yield from session.receive()
        self._inbox[(peer, me)] = data
        self._arrivals[(peer, me)].succeed()
        session.close()
