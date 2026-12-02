import itertools
from dataclasses import dataclass

import simpy

from tls_sim.network.link import Link
from tls_sim.network.packet import Address, Packet, Reassembler, fragment
from tls_sim.network.routing import RoutingTable
from tls_sim.protocol.messages import Message


class NetworkNode:
    def __init__(self, name: str):
        self.name = name
        self.links: dict[str, Link] = {}

    def attach(self, neighbor: str, link: Link) -> None:
        self.links[neighbor] = link

    def receive(self, packet: Packet) -> None:
        raise NotImplementedError


class Switch(NetworkNode):
    def __init__(self, name: str, routing: RoutingTable):
        super().__init__(name)
        self._routing = routing

    def receive(self, packet: Packet) -> None:
        hop = self._routing.next_hop(self.name, packet.destination.host, packet.flow)
        self.links[hop].send(packet)


@dataclass(frozen=True)
class Datagram:
    source: Address
    message: Message


class Socket:
    def __init__(self, host: "Host", address: Address):
        self._host = host
        self._inbox = simpy.Store(host.env)
        self.address = address

    def send(self, destination: Address, message: Message) -> None:
        self._host.transmit(self.address, destination, message)

    def receive(self) -> simpy.Event:
        return self._inbox.get()

    def deliver(self, datagram: Datagram) -> None:
        self._inbox.put(datagram)

    def close(self) -> None:
        self._host.release(self.address.port)


class Host(NetworkNode):
    FIRST_EPHEMERAL_PORT = 49152

    def __init__(self, env: simpy.Environment, name: str):
        super().__init__(name)
        self.env = env
        self._sockets: dict[int, Socket] = {}
        self._reassembler = Reassembler()
        self._message_ids = itertools.count()
        self._ephemeral_ports = itertools.count(self.FIRST_EPHEMERAL_PORT)

    def open(self, port: int | None = None) -> Socket:
        port = next(self._ephemeral_ports) if port is None else port
        if port in self._sockets:
            raise ValueError(f"port {port} on {self.name} is already in use")
        socket = self._sockets[port] = Socket(self, Address(self.name, port))
        return socket

    def release(self, port: int) -> None:
        self._sockets.pop(port, None)

    def transmit(self, source: Address, destination: Address, message: Message) -> None:
        uplink = next(iter(self.links.values()))
        message_id = next(self._message_ids)
        for packet in fragment(message.to_bytes(), source, destination, message_id, uplink.config.mtu):
            uplink.send(packet)

    def receive(self, packet: Packet) -> None:
        data = self._reassembler.add(packet)
        socket = self._sockets.get(packet.destination.port)
        if data is not None and socket is not None:
            socket.deliver(Datagram(packet.source, Message.from_bytes(data)))
