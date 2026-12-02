from collections import Counter

import pytest

from tls_sim.network.routing import RoutingTable
from tls_sim.network.topology import Layer, build_fat_tree

LAYER_ORDER = [Layer.HOST, Layer.EDGE, Layer.AGGREGATION, Layer.CORE]


@pytest.fixture(scope="module")
def topology():
    return build_fat_tree(4)


@pytest.fixture(scope="module")
def routing(topology):
    return RoutingTable(topology)


@pytest.mark.parametrize("k, hosts, switches, links", [(2, 2, 5, 6), (4, 16, 20, 48), (6, 54, 45, 162)])
def test_fat_tree_size(k, hosts, switches, links):
    topology = build_fat_tree(k)
    assert len(topology.in_layer(Layer.HOST)) == hosts == k ** 3 // 4
    assert len(topology.nodes) - hosts == switches == 5 * k * k // 4
    assert len(topology.links) == links == 3 * k ** 3 // 4


def test_odd_arity_is_rejected():
    with pytest.raises(ValueError):
        build_fat_tree(3)


def test_every_switch_has_k_ports(topology):
    for node in topology.nodes:
        expected = 1 if node.layer is Layer.HOST else 4
        assert len(topology.neighbors(node.name)) == expected


@pytest.mark.parametrize("destination, hops", [("h1", 2), ("h2", 4), ("h15", 6)])
def test_path_length_depends_on_locality(routing, destination, hops):
    assert len(routing.path("h0", destination, flow=0)) - 1 == hops


def test_all_paths_go_up_then_down(topology, routing):
    hosts = [node.name for node in topology.in_layer(Layer.HOST)]
    for source in hosts:
        for destination in hosts:
            if source == destination:
                continue
            levels = [LAYER_ORDER.index(topology.node(name).layer) for name in routing.path(source, destination, 1)]
            peak = levels.index(max(levels))
            assert levels[:peak + 1] == sorted(levels[:peak + 1])
            assert levels[peak:] == sorted(levels[peak:], reverse=True)


def test_ecmp_spreads_flows_over_all_cores(routing):
    cores = Counter(routing.path("h0", "h15", flow)[3] for flow in range(1000))
    assert set(cores) == {"c0", "c1", "c2", "c3"}
    assert min(cores.values()) > 150


def test_same_flow_keeps_same_path(routing):
    assert routing.path("h0", "h15", 42) == routing.path("h0", "h15", 42)
