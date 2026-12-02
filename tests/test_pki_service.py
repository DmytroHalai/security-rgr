import threading

import pytest

from tls_sim.crypto.asymmetric import RsaKeyPair
from tls_sim.pki.authority import CertificateAuthority, Verdict
from tls_sim.pki.client import CertificateAuthorityClient
from tls_sim.pki.messages import VerifyResponse
from tls_sim.pki.server import CertificateAuthorityServer


@pytest.fixture(scope="module")
def authority():
    return CertificateAuthority("Test Root CA")


@pytest.fixture(scope="module")
def ca_client(authority):
    server = CertificateAuthorityServer(("127.0.0.1", 0), authority)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield CertificateAuthorityClient(server.server_address)
    server.shutdown()
    server.server_close()


@pytest.fixture(scope="module")
def server_key():
    return RsaKeyPair.generate()


@pytest.mark.parametrize("verdict", [Verdict(True, "ok"), Verdict(False, "revoked")])
def test_verify_response_carries_verdict(verdict):
    assert VerifyResponse.from_verdict(verdict).to_verdict() == verdict


def test_issued_certificate_is_signed_by_root(ca_client, authority, server_key):
    certificate = ca_client.issue("server", server_key.public_key)
    assert certificate.subject == "server"
    assert certificate.is_issued_by(authority.root_certificate)


def test_remote_verification_accepts_issued_certificate(ca_client, server_key):
    certificate = ca_client.issue("server", server_key.public_key)
    assert ca_client.verify(certificate) == Verdict(True, "ok")


def test_remote_verification_rejects_revoked_certificate(ca_client, authority, server_key):
    certificate = ca_client.issue("server", server_key.public_key)
    authority.revoke(certificate)
    assert ca_client.verify(certificate) == Verdict(False, "revoked")


def test_remote_verification_rejects_foreign_certificate(ca_client, server_key):
    foreign = CertificateAuthority("Evil CA").issue("server", server_key.public_key)
    assert not ca_client.verify(foreign).valid
