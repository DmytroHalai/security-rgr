from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

_OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


class RsaPublicKey:
    def __init__(self, key: rsa.RSAPublicKey):
        self._key = key

    @classmethod
    def from_pem(cls, pem: bytes) -> "RsaPublicKey":
        return cls(serialization.load_pem_public_key(pem))

    @property
    def native(self) -> rsa.RSAPublicKey:
        return self._key

    def to_pem(self) -> bytes:
        return self._key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def encrypt(self, data: bytes) -> bytes:
        return self._key.encrypt(data, _OAEP)


class RsaKeyPair:
    KEY_SIZE = 2048
    PUBLIC_EXPONENT = 65537

    def __init__(self, private_key: rsa.RSAPrivateKey):
        self._private_key = private_key
        self.public_key = RsaPublicKey(private_key.public_key())

    @classmethod
    def generate(cls) -> "RsaKeyPair":
        return cls(rsa.generate_private_key(
            public_exponent=cls.PUBLIC_EXPONENT,
            key_size=cls.KEY_SIZE,
        ))

    def decrypt(self, ciphertext: bytes) -> bytes:
        return self._private_key.decrypt(ciphertext, _OAEP)

    def sign_certificate(self, builder: x509.CertificateBuilder) -> x509.Certificate:
        return builder.sign(self._private_key, hashes.SHA256())
