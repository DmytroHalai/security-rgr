from datetime import datetime

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

from tls_sim.crypto.asymmetric import RsaPublicKey


def common_name(name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])


class Certificate:
    def __init__(self, certificate: x509.Certificate):
        self._certificate = certificate

    @classmethod
    def from_pem(cls, pem: bytes) -> "Certificate":
        return cls(x509.load_pem_x509_certificate(pem))

    def to_pem(self) -> bytes:
        return self._certificate.public_bytes(serialization.Encoding.PEM)

    @property
    def subject(self) -> str:
        return _common_name_of(self._certificate.subject)

    @property
    def issuer(self) -> str:
        return _common_name_of(self._certificate.issuer)

    @property
    def serial(self) -> int:
        return self._certificate.serial_number

    @property
    def public_key(self) -> RsaPublicKey:
        return RsaPublicKey(self._certificate.public_key())

    def is_issued_by(self, issuer: "Certificate") -> bool:
        try:
            self._certificate.verify_directly_issued_by(issuer._certificate)
        except (ValueError, TypeError, InvalidSignature):
            return False
        return True

    def is_valid_at(self, moment: datetime) -> bool:
        return self._certificate.not_valid_before_utc <= moment <= self._certificate.not_valid_after_utc

    def __str__(self) -> str:
        return f"{self.subject} (serial {self.serial:x}, issued by {self.issuer})"


def _common_name_of(name: x509.Name) -> str:
    return name.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
