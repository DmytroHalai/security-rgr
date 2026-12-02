import os
import random

import pytest
import simpy

from tls_sim.network.link import Link, LinkConfig
from tls_sim.network.network import Network
from tls_sim.network.packet import Address, Packet, Reassembler, fragment
from tls_sim.network.topology import build_fat_tree
from tls_sim.protocol.messages import ApplicationData

SOURCE, DESTINATION = Address("h0", 49152), Address("h15", 443)


class Sink:
    def __init__(self, env):
        self.env = env
        self.arrivals = []

    def receive(self, packet):
        self.arrivals.append((self.env.now, packet))


def send_and_receive(network, source, destination, message):
    """Sends one message between hosts and returns (delivered message, elapsed time)."""
    receiver = network.host(destination).open(443)
    sender = network.host(source).open()
    sender.send(receiver.address, message)
    datagram = network.env.run(receiver.receive())
    return datagram.message, network.env.now


def test_fragments_fit_mtu_and_reassemble_in_any_order():
    data = os.urandom(1000)
    packets = fragment(data, SOURCE, DESTINATION, 1, mtu=127)
    assert all(packet.size <= 127 for packet in packets)
    random.shuffle(packets)
    reassembler = Reassembler()
    results = [reassembler.add(packet) for packet in packets]
    assert results[:-1] == [None] * (len(packets) - 1)
    assert results[-1] == data


def test_mtu_smaller_than_header_is_rejected():
    with pytest.raises(ValueError):
        fragment(b"data", SOURCE, DESTINATION, 1, mtu=Packet.HEADER_SIZE)


def test_link_delay_is_transmission_plus_latency():
    env = simpy.Environment()
    sink = Sink(env)
    config = LinkConfig()
    packet = fragment(b"x" * 100, SOURCE, DESTINATION, 1, config.mtu)[0]
    Link(env, config, sink).send(packet)
    env.run()
    assert sink.arrivals[0][0] == pytest.approx(packet.size / config.bandwidth + config.latency)


def test_link_transmits_one_packet_at_a_time():
    env = simpy.Environment()
    sink = Sink(env)
    config = LinkConfig()
    link = Link(env, config, sink)
    for packet in fragment(b"x" * 500, SOURCE, DESTINATION, 1, config.mtu):
        link.send(packet)
    env.run()
    times = [time for time, _ in sink.arrivals]
    gaps = [later - earlier for earlier, later in zip(times, times[1:])]
    assert all(gap >= config.mtu / config.bandwidth - 1e-12 for gap in gaps[:-1])


def test_link_rejects_packet_larger_than_mtu():
    env = simpy.Environment()
    link = Link(env, LinkConfig(mtu=64), Sink(env))
    with pytest.raises(ValueError):
        link.send(fragment(b"x" * 100, SOURCE, DESTINATION, 1, mtu=127)[0])


@pytest.mark.parametrize("destination", [f"h{i}" for i in range(1, 16)])
def test_message_crosses_fat_tree_intact(destination):
    message = ApplicationData(os.urandom(2000))
    delivered, _ = send_and_receive(Network(build_fat_tree(4)), "h0", destination, message)
    assert delivered == message


def test_smaller_mtu_means_more_packets_and_more_time():
    message = ApplicationData(os.urandom(2000))
    packets, elapsed = {}, {}
    for mtu in (64, 127):
        network = Network(build_fat_tree(4), LinkConfig(mtu=mtu))
        _, elapsed[mtu] = send_and_receive(network, "h0", "h15", message)
        packets[mtu] = network.links[("h0", "e0.0")].stats.packets
    assert packets[64] > packets[127]
    assert elapsed[64] > elapsed[127]


def test_port_cannot_be_opened_twice():
    host = Network(build_fat_tree(4)).host("h0")
    host.open(443)
    with pytest.raises(ValueError):
        host.open(443)


def test_switch_is_not_a_host():
    with pytest.raises(ValueError):
        Network(build_fat_tree(4)).host("c0")
