import hashlib
from collections import deque

from tls_sim.network.topology import Topology


class RoutingTable:
    """Shortest-path routing with per-hop ECMP; in a fat tree shortest paths are up/down paths."""

    def __init__(self, topology: Topology):
        self._topology = topology
        self._distances = {node.name: self._distances_to(node.name) for node in topology.nodes}

    def next_hops(self, node: str, destination: str) -> list[str]:
        distance = self._distances[destination]
        return [hop for hop in self._topology.neighbors(node) if distance[hop] == distance[node] - 1]

    def next_hop(self, node: str, destination: str, flow: str | int) -> str:
        hops = self.next_hops(node, destination)
        return hops[_hash(f"{node}/{flow}") % len(hops)]

    def path(self, source: str, destination: str, flow: str | int) -> list[str]:
        path = [source]
        while path[-1] != destination:
            path.append(self.next_hop(path[-1], destination, flow))
        return path

    def _distances_to(self, destination: str) -> dict[str, int]:
        distances = {destination: 0}
        queue = deque([destination])
        while queue:
            node = queue.popleft()
            for neighbor in self._topology.neighbors(node):
                if neighbor not in distances:
                    distances[neighbor] = distances[node] + 1
                    queue.append(neighbor)
        return distances


def _hash(key: str) -> int:
    return int.from_bytes(hashlib.blake2b(key.encode(), digest_size=4).digest())
