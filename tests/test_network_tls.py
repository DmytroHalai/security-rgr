import pytest

from tls_sim.network.fabric import SecureFatTree
from tls_sim.network.link import LinkConfig
from tls_sim.network.packet import Address
from tls_sim.network.tls import TLS_PORT
from tls_sim.pki.authority import CertificateAuthority
from tls_sim.pki.identity import Identity
from tls_sim.protocol.handshake import HandshakeError


def run(fabric, process):
    return fabric.env.run(fabric.env.process(process))


def enrolled(config=LinkConfig()):
    fabric = SecureFatTree(4, config)
    run(fabric, fabric.enroll_all())
    return fabric


def echo(session):
    data = yield from session.receive()
    session.send(data[::-1])


def exchange(fabric, client, server, data=b"secret"):
    session = yield from fabric.nodes[client].connect(Address(server, TLS_PORT))
    session.send(data)
    return (yield from session.receive())


@pytest.fixture
def fabric():
    return enrolled()


def test_every_host_is_enrolled_by_network_ca(fabric):
    for name, node in fabric.nodes.items():
        assert node.identity.name == name
        assert fabric.authority.verify(node.identity.certificate).valid


@pytest.mark.parametrize("client, server", [("h0", "h1"), ("h0", "h2"), ("h0", "h15"), ("h9", "h4")])
def test_handshake_between_any_pair(fabric, client, server):
    fabric.nodes[server].listen(echo)
    assert run(fabric, exchange(fabric, client, server)) == b"terces"


def test_server_handles_concurrent_handshakes(fabric):
    fabric.nodes["h15"].listen(echo)
    clients = ["h0", "h4", "h8", "h12"]
    processes = [fabric.env.process(exchange(fabric, client, "h15", client.encode())) for client in clients]
    results = fabric.env.run(fabric.env.all_of(processes))
    assert [results[process] for process in processes] == [client.encode()[::-1] for client in clients]


def test_handshake_works_with_tiny_mtu():
    fabric = enrolled(LinkConfig(mtu=48))
    fabric.nodes["h15"].listen(echo)
    assert run(fabric, exchange(fabric, "h0", "h15")) == b"terces"


def test_revoked_server_certificate_is_rejected(fabric):
    fabric.authority.revoke(fabric.nodes["h15"].identity.certificate)
    fabric.nodes["h15"].listen(echo)
    with pytest.raises(HandshakeError, match="revoked"):
        run(fabric, exchange(fabric, "h0", "h15"))


def test_impostor_certificate_is_rejected(fabric):
    fabric.nodes["h15"].identity = Identity.issued_by(CertificateAuthority("RGR Root CA"), "h15")
    fabric.nodes["h15"].listen(echo)
    with pytest.raises(HandshakeError, match="rejected"):
        run(fabric, exchange(fabric, "h0", "h15"))
