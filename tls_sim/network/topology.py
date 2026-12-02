from dataclasses import dataclass
from enum import Enum


class Layer(Enum):
    HOST = "host"
    EDGE = "edge"
    AGGREGATION = "aggregation"
    CORE = "core"
    SERVICE = "service"


@dataclass(frozen=True)
class Node:
    name: str
    layer: Layer
    pod: int | None = None


class Topology:
    def __init__(self):
        self._nodes: dict[str, Node] = {}
        self._neighbors: dict[str, list[str]] = {}

    def add(self, node: Node) -> Node:
        self._nodes[node.name] = node
        self._neighbors[node.name] = []
        return node

    def connect(self, a: Node, b: Node) -> None:
        self._neighbors[a.name].append(b.name)
        self._neighbors[b.name].append(a.name)

    def node(self, name: str) -> Node:
        return self._nodes[name]

    def neighbors(self, name: str) -> list[str]:
        return self._neighbors[name]

    @property
    def nodes(self) -> list[Node]:
        return list(self._nodes.values())

    def in_layer(self, layer: Layer) -> list[Node]:
        return [node for node in self._nodes.values() if node.layer is layer]

    @property
    def links(self) -> list[tuple[str, str]]:
        return [(a, b) for a, neighbors in self._neighbors.items() for b in neighbors if a < b]


def attach_service(topology: Topology, name: str, switch: str) -> Node:
    service = topology.add(Node(name, Layer.SERVICE))
    topology.connect(service, topology.node(switch))
    return service


def build_fat_tree(k: int) -> Topology:
    """k-ary fat tree (Al-Fares et al., 2008): k pods, (k/2)^2 cores, k^3/4 hosts."""
    if k < 2 or k % 2:
        raise ValueError("k must be a positive even number")
    half = k // 2
    topology = Topology()
    cores = [topology.add(Node(f"c{i}", Layer.CORE)) for i in range(half * half)]
    for pod in range(k):
        aggregations = [topology.add(Node(f"a{pod}.{i}", Layer.AGGREGATION, pod)) for i in range(half)]
        edges = [topology.add(Node(f"e{pod}.{i}", Layer.EDGE, pod)) for i in range(half)]
        for i, aggregation in enumerate(aggregations):
            for edge in edges:
                topology.connect(aggregation, edge)
            for core in cores[i * half:(i + 1) * half]:
                topology.connect(aggregation, core)
        for i, edge in enumerate(edges):
            for j in range(half):
                host = topology.add(Node(f"h{(pod * half + i) * half + j}", Layer.HOST, pod))
                topology.connect(edge, host)
    return topology
