from dataclasses import dataclass

from tls_sim.crypto.asymmetric import RsaKeyPair
from tls_sim.pki.authority import CertificateIssuer
from tls_sim.pki.certificate import Certificate


@dataclass(frozen=True)
class Identity:
    key_pair: RsaKeyPair
    certificate: Certificate

    @classmethod
    def issued_by(cls, issuer: CertificateIssuer, name: str) -> "Identity":
        key_pair = RsaKeyPair.generate()
        return cls(key_pair, issuer.issue(name, key_pair.public_key))

    @property
    def name(self) -> str:
        return self.certificate.subject
