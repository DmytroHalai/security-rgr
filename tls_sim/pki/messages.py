from dataclasses import dataclass

from tls_sim.pki.authority import Verdict
from tls_sim.protocol.messages import Message

_VALID, _INVALID = b"\x01", b"\x00"


@dataclass(frozen=True)
class IssueRequest(Message):
    TYPE = 20
    subject: bytes
    public_key: bytes


@dataclass(frozen=True)
class IssueResponse(Message):
    TYPE = 21
    certificate: bytes


@dataclass(frozen=True)
class VerifyRequest(Message):
    TYPE = 22
    certificate: bytes


@dataclass(frozen=True)
class VerifyResponse(Message):
    TYPE = 23
    valid: bytes
    reason: bytes

    @classmethod
    def from_verdict(cls, verdict: Verdict) -> "VerifyResponse":
        return cls(_VALID if verdict.valid else _INVALID, verdict.reason.encode())

    def to_verdict(self) -> Verdict:
        return Verdict(self.valid == _VALID, self.reason.decode())
