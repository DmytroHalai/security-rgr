from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Protocol

from cryptography import x509

from tls_sim.crypto.asymmetric import RsaKeyPair, RsaPublicKey
from tls_sim.pki.certificate import Certificate, common_name


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class Verdict:
    valid: bool
    reason: str


class CertificateIssuer(Protocol):
    def issue(self, subject: str, public_key: RsaPublicKey) -> Certificate: ...


class CertificateVerifier(Protocol):
    def verify(self, certificate: Certificate) -> Verdict: ...


class CertificateAuthority:
    VALIDITY = timedelta(days=365)

    def __init__(self, name: str, clock: Callable[[], datetime] = utc_now):
        self.name = name
        self._clock = clock
        self._key_pair = RsaKeyPair.generate()
        self._revoked: set[int] = set()
        self.root_certificate = self._sign(name, self._key_pair.public_key, is_ca=True)

    def issue(self, subject: str, public_key: RsaPublicKey) -> Certificate:
        return self._sign(subject, public_key, is_ca=False)

    def revoke(self, certificate: Certificate) -> None:
        self._revoked.add(certificate.serial)

    def verify(self, certificate: Certificate) -> Verdict:
        if not certificate.is_issued_by(self.root_certificate):
            return Verdict(False, f"not issued by {self.name}")
        if not certificate.is_valid_at(self._clock()):
            return Verdict(False, "expired or not yet valid")
        if certificate.serial in self._revoked:
            return Verdict(False, "revoked")
        return Verdict(True, "ok")

    def _sign(self, subject: str, public_key: RsaPublicKey, is_ca: bool) -> Certificate:
        now = self._clock()
        builder = (
            x509.CertificateBuilder()
            .subject_name(common_name(subject))
            .issuer_name(common_name(self.name))
            .public_key(public_key.native)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + self.VALIDITY)
            .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
        )
        return Certificate(self._key_pair.sign_certificate(builder))
