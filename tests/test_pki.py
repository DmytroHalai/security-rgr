from datetime import timedelta

import pytest

from tls_sim.crypto.asymmetric import RsaKeyPair
from tls_sim.pki.authority import CertificateAuthority, Verdict, utc_now
from tls_sim.pki.certificate import Certificate


class FakeClock:
    def __init__(self):
        self.now = utc_now()

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def authority(clock):
    return CertificateAuthority("Test Root CA", clock=clock)


@pytest.fixture(scope="module")
def server_key():
    return RsaKeyPair.generate()


def test_root_certificate_is_self_signed(authority):
    root = authority.root_certificate
    assert root.subject == root.issuer == "Test Root CA"
    assert root.is_issued_by(root)


def test_issued_certificate_survives_pem_roundtrip(authority, server_key):
    certificate = Certificate.from_pem(authority.issue("server", server_key.public_key).to_pem())
    assert certificate.subject == "server"
    assert certificate.issuer == "Test Root CA"
    assert certificate.public_key.to_pem() == server_key.public_key.to_pem()
    assert authority.verify(certificate) == Verdict(True, "ok")


def test_certificate_from_foreign_authority_is_rejected(authority, server_key):
    foreign = CertificateAuthority("Test Root CA").issue("server", server_key.public_key)
    assert not authority.verify(foreign).valid


def test_expired_certificate_is_rejected(authority, clock, server_key):
    certificate = authority.issue("server", server_key.public_key)
    clock.now += CertificateAuthority.VALIDITY + timedelta(days=1)
    assert authority.verify(certificate) == Verdict(False, "expired or not yet valid")


def test_revoked_certificate_is_rejected(authority, server_key):
    certificate = authority.issue("server", server_key.public_key)
    authority.revoke(certificate)
    assert authority.verify(certificate) == Verdict(False, "revoked")
