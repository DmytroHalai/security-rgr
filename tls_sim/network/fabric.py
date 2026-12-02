from typing import Generator

from tls_sim.network.ca import CertificateAuthorityNode
from tls_sim.network.link import LinkConfig
from tls_sim.network.network import Network
from tls_sim.network.tls import TlsNode
from tls_sim.network.topology import Layer, attach_service, build_fat_tree
from tls_sim.pki.authority import CertificateAuthority
from tls_sim.pki.service import CertificateAuthorityService

CA_NAME = "ca"
CA_SWITCH = "c0"


class SecureFatTree:
    """Fat tree with a CA attached to a core switch and a TLS endpoint on every host."""

    def __init__(self, k: int = 4, config: LinkConfig = LinkConfig()):
        topology = build_fat_tree(k)
        attach_service(topology, CA_NAME, CA_SWITCH)
        self.network = Network(topology, config)
        self.authority = CertificateAuthority("RGR Root CA")
        self.ca = CertificateAuthorityNode(self.network.host(CA_NAME), CertificateAuthorityService(self.authority))
        self.nodes = {
            node.name: TlsNode(self.network.host(node.name), self.ca.address)
            for node in topology.in_layer(Layer.HOST)
        }

    @property
    def env(self):
        return self.network.env

    def enroll_all(self) -> Generator:
        yield self.env.all_of([self.env.process(node.enroll()) for node in self.nodes.values()])
