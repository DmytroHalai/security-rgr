from dataclasses import dataclass

import simpy

from tls_sim.network.link import Link, LinkConfig, LinkStats
from tls_sim.network.nodes import Host, NetworkNode, Switch
from tls_sim.network.routing import RoutingTable
from tls_sim.network.topology import Layer, Node, Topology


@dataclass(frozen=True)
class TrafficSummary:
    frames: int
    bytes: int
    max_queue: int
    busiest_link: tuple[str, str]
    busiest_link_bytes: int


class Network:
    def __init__(self, topology: Topology, config: LinkConfig = LinkConfig()):
        self.env = simpy.Environment()
        self.topology = topology
        self.routing = RoutingTable(topology)
        self._nodes = {node.name: self._create(node) for node in topology.nodes}
        self.links: dict[tuple[str, str], Link] = {}
        for a, b in topology.links:
            self._connect(a, b, config)
            self._connect(b, a, config)

    def host(self, name: str) -> Host:
        node = self._nodes[name]
        if not isinstance(node, Host):
            raise ValueError(f"{name} is not a host")
        return node

    @property
    def hosts(self) -> list[Host]:
        return [node for node in self._nodes.values() if isinstance(node, Host)]

    def reset_stats(self) -> None:
        for link in self.links.values():
            link.stats = LinkStats()

    def traffic(self) -> TrafficSummary:
        stats = {name: link.stats for name, link in self.links.items()}
        busiest = max(stats, key=lambda name: stats[name].bytes)
        return TrafficSummary(
            frames=sum(item.packets for item in stats.values()),
            bytes=sum(item.bytes for item in stats.values()),
            max_queue=max(item.max_queue for item in stats.values()),
            busiest_link=busiest,
            busiest_link_bytes=stats[busiest].bytes,
        )

    def run(self, until: float | simpy.Event | None = None) -> None:
        self.env.run(until)

    def _create(self, node: Node) -> NetworkNode:
        if node.layer in (Layer.HOST, Layer.SERVICE):
            return Host(self.env, node.name)
        return Switch(node.name, self.routing)

    def _connect(self, source: str, target: str, config: LinkConfig) -> None:
        link = Link(self.env, config, self._nodes[target])
        self._nodes[source].attach(target, link)
        self.links[(source, target)] = link
