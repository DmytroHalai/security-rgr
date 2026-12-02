import simpy

from tls_sim.network.link import Link, LinkConfig
from tls_sim.network.nodes import Host, NetworkNode, Switch
from tls_sim.network.routing import RoutingTable
from tls_sim.network.topology import Layer, Node, Topology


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
