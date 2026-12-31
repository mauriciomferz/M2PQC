from __future__ import annotations

import base64
import copy
import hashlib
import json
import secrets
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from m2pqc.errors import ServiceError
from m2pqc.pqc_token import (
    HYBRID_ALGORITHM,
    derive_key_id,
    prepare_token,
    public_key_document,
    verify_hybrid_token,
)


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class FakePQC:
    """Format-test double; never represented as a cryptographic qualification."""

    def __init__(self, public: bytes):
        self.public = public
        self.calls = 0

    @staticmethod
    def signature(public: bytes, message: bytes) -> bytes:
        return hashlib.shake_256(b"format-test-only\x00" + public + message).digest(3309)

    def verify(self, public: bytes, message: bytes, signature: bytes) -> bool:
        self.calls += 1
        return secrets.compare_digest(self.signature(public, message), signature)


class HybridTokenTests(unittest.TestCase):
    def setUp(self):
        self.now = 1_800_000_000
        self.private = Ed25519PrivateKey.generate()
        classical = self.private.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self.pqc_public = b"format-test-public-key" * 90
        self.pqc_public = self.pqc_public[:1974]
        self.key_id = derive_key_id(classical, self.pqc_public)
        self.public = public_key_document(self.key_id, classical, self.pqc_public)
        self.fake = FakePQC(self.pqc_public)
        self.context = {"expected_issuer": "https://issuer.example.test", "expected_audience": "payments-api"}

    def issue(self, **changes):
        options = {
            "subject": "service:payments", "issuer": "https://issuer.example.test",
            "audience": "payments-api", "lifetime_seconds": 300, "now": self.now,
            "token_id": "m2pqc-test-token-1",
        }
        options.update(changes)
        prepared = prepare_token(self.key_id, **options)
        classical = self.private.sign(prepared.classical_message)
        pqc = self.fake.signature(self.pqc_public, prepared.pqc_message)
        return prepared.encode(classical, pqc)

    def verify(self, token=None, **changes):
        options = {**self.context, "now": self.now, "pqc_verify": self.fake.verify}
        options.update(changes)
        return verify_hybrid_token(self.issue() if token is None else token, self.public, **options)

    def assert_code(self, code, callable_, *args, **kwargs):
        with self.assertRaises(ServiceError) as caught:
            callable_(*args, **kwargs)
        self.assertEqual(code, caught.exception.code)
        return caught.exception

    def test_valid_token_has_exact_claims_and_hybrid_policy(self):
        result = self.verify()
        self.assertEqual("Ed25519+ML-DSA-65", result["header"]["alg"])
        self.assertEqual("hybrid", result["mode"])
        self.assertEqual("service:payments", result["payload"]["sub"])
        self.assertEqual("m2pqc.token.pqc.v1", result["pqcContext"])
        self.assertEqual(1, self.fake.calls)
        self.assertEqual(5, len(self.issue().split(".")))

    def test_classical_only_and_pqc_only_never_satisfy_hybrid(self):
        segments = self.issue().split(".")
        classical_only = ".".join([*segments[:3], segments[3], ""])
        self.assert_code("TOKEN_INVALID", self.verify, classical_only)
        pqc_only = ".".join([*segments[:3], "", segments[4]])
        self.assert_code("TOKEN_INVALID", self.verify, pqc_only)
        segments[4] = "A" * len(segments[4])
        self.assert_code("TOKEN_SIGNATURE_INVALID", self.verify, ".".join(segments))

    def test_each_signature_half_is_independently_required(self):
        token = self.issue()
        segments = token.split(".")
        for index in (3, 4):
            with self.subTest(signature=index):
                altered = segments.copy()
                raw = bytearray(base64.urlsafe_b64decode(altered[index] + "=" * (-len(altered[index]) % 4)))
                raw[0] ^= 1
                altered[index] = b64url(bytes(raw))
                self.assert_code("TOKEN_SIGNATURE_INVALID", self.verify, ".".join(altered))
        self.assert_code("TOKEN_SIGNATURE_INVALID", self.verify, token, pqc_verify=lambda *_args: False)

    def test_header_algorithm_mode_type_and_key_cannot_be_substituted(self):
        for name, value in [
            ("alg", "Ed25519"), ("mode", "classical"), ("typ", "JWT"), ("kid", "m2pqc-hybrid-attacker"),
        ]:
            with self.subTest(field=name):
                segments = self.issue().split(".")
                header = json.loads(base64.urlsafe_b64decode(segments[1] + "=="))
                header[name] = value
                segments[1] = b64url(json.dumps(header, sort_keys=True, separators=(",", ":")).encode())
                self.assert_code("TOKEN_INVALID", self.verify, ".".join(segments))

    def test_issuer_audience_and_temporal_context_are_enforced(self):
        self.assert_code("TOKEN_CONTEXT_MISMATCH", self.verify, expected_issuer="https://other.example.test")
        self.assert_code("TOKEN_CONTEXT_MISMATCH", self.verify, expected_audience="other-api")
        self.assert_code("TOKEN_EXPIRED", self.verify, now=self.now + 300)
        self.verify(now=self.now + 299)
        future = self.issue(now=self.now + 20)
        self.assert_code("TOKEN_NOT_YET_VALID", self.verify, future)
        self.assertEqual("service:payments", self.verify(future, leeway_seconds=20)["payload"]["sub"])
        self.assert_code("TOKEN_VERIFIER_INVALID", self.verify, leeway_seconds=31)

    def test_payload_change_invalidates_signatures(self):
        segments = self.issue().split(".")
        payload = json.loads(base64.urlsafe_b64decode(segments[2] + "=="))
        payload["sub"] = "service:attacker"
        segments[2] = b64url(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
        self.assert_code("TOKEN_SIGNATURE_INVALID", self.verify, ".".join(segments))

    def test_duplicate_and_noncanonical_json_are_rejected(self):
        token = self.issue()
        segments = token.split(".")
        duplicate = b'{"alg":"Ed25519+ML-DSA-65","alg":"Ed25519","kid":"x"}'
        segments[1] = b64url(duplicate)
        self.assert_code("TOKEN_INVALID", self.verify, ".".join(segments))
        segments = token.split(".")
        payload = json.loads(base64.urlsafe_b64decode(segments[2] + "=="))
        segments[2] = b64url(json.dumps(payload, indent=2).encode())
        self.assert_code("TOKEN_INVALID", self.verify, ".".join(segments))

    def test_encoding_segment_count_and_size_are_strict(self):
        token = self.issue()
        for candidate in ("", token + ".extra", token.replace("m2pqc1.", "m2pqc2.", 1), token + "=", "A" * 16385):
            with self.subTest(length=len(candidate)):
                self.assert_code("TOKEN_INVALID", self.verify, candidate)
        segments = token.split(".")
        segments[3] += "="
        self.assert_code("TOKEN_INVALID", self.verify, ".".join(segments))

    def test_invalid_claim_shapes_and_windows_fail_closed(self):
        for changes in [
            {"subject": "contains space"}, {"issuer": ""}, {"audience": "é"},
            {"token_id": "x" * 257}, {"lifetime_seconds": 0}, {"lifetime_seconds": 86401},
            {"lifetime_seconds": True}, {"now": True},
        ]:
            with self.subTest(changes=changes):
                with self.assertRaises(ServiceError):
                    self.issue(**changes)

    def test_public_key_document_schema_and_algorithm_confusion_are_rejected(self):
        for mutate in (
            lambda value: value.update(schemaVersion="other"),
            lambda value: value.update(mode="classical"),
            lambda value: value["classical"].update(algorithm="RSA-SHA256"),
            lambda value: value["pqc"].update(algorithm="ML-DSA-44"),
            lambda value: value["pqc"].update(standard="FIPS 205"),
            lambda value: value.update(keyId="m2pqc-hybrid-attacker"),
        ):
            with self.subTest(mutate=mutate):
                altered = copy.deepcopy(self.public)
                mutate(altered)
                with self.assertRaises(ServiceError) as caught:
                    verify_hybrid_token(
                        self.issue(), altered, **self.context, now=self.now, pqc_verify=self.fake.verify,
                    )
                self.assertEqual("TOKEN_KEY_INVALID", caught.exception.code)

    def test_public_document_contains_no_private_material(self):
        serialized = json.dumps(self.public).lower()
        for forbidden in ("private", "seed", "secret", "pin", "wrapped"):
            self.assertNotIn(forbidden, serialized)
        self.assertEqual(HYBRID_ALGORITHM, "Ed25519+ML-DSA-65")

    def test_key_id_is_bound_to_both_public_keys(self):
        other = bytes(self.pqc_public)
        altered = other[:-1] + bytes([other[-1] ^ 1])
        self.assertNotEqual(self.key_id, derive_key_id(
            base64.b64decode(self.public["classical"]["subjectPublicKeyInfo"]), altered,
        ))


if __name__ == "__main__":
    unittest.main()
