from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from m2pqc.errors import ServiceError
from m2pqc.hsm import DevelopmentSoftwareHSM
from m2pqc.models import canonical_json
from m2pqc.policy import POLICY_SIGNATURE_DOMAIN, PolicyEngine

from .helpers import TEST_TEMP_ROOT, policy_document


class SignedPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="m2pqc-policy-signing-", dir=TEST_TEMP_ROOT)
        self.root = Path(self.temporary.name)
        self.hsm = DevelopmentSoftwareHSM(self.root / "development-test-keys")
        self.policy_path = self.root / "policy.json"
        self.signature_path = self.root / "policy-signatures.json"
        self.keys = {key_id: self.hsm.public_key(key_id) for key_id in ("dev-builder", "dev-receipt")}
        self.policy = policy_document()
        self.write_signed_policy(self.policy)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write_signed_policy(self, policy: dict, signers: tuple[str, ...] = ("dev-builder", "dev-receipt")) -> None:
        self.policy_path.write_bytes(canonical_json(policy))
        bundle_hash = hashlib.sha256(b"M2PQC-POLICY-V1\0" + canonical_json(policy)).hexdigest()
        signatures = [
            {
                "keyId": key_id,
                "algorithm": "Ed25519",
                "signature": base64.b64encode(
                    self.hsm.sign(key_id, POLICY_SIGNATURE_DOMAIN + canonical_json(policy), "Ed25519")
                ).decode("ascii"),
            }
            for key_id in signers
        ]
        self.signature_path.write_bytes(canonical_json({"policyBundleHash": bundle_hash, "signatures": signatures}))

    def engine(self, required: int = 2) -> PolicyEngine:
        return PolicyEngine(
            self.policy_path, signature_path=self.signature_path,
            signer_public_keys=self.keys, required_signatures=required,
        )

    def test_two_distinct_signatures_authenticate_exact_bundle(self):
        engine = self.engine()
        self.assertEqual("test-v1", engine.bundle_version)
        engine.reload()

    def test_policy_tampering_and_hash_substitution_fail(self):
        policy = dict(self.policy)
        policy["bundleVersion"] = "tampered"
        self.policy_path.write_bytes(canonical_json(policy))
        with self.assertRaises(ServiceError) as caught:
            self.engine()
        self.assertEqual("POLICY_SIGNATURE_INVALID", caught.exception.code)

        self.write_signed_policy(self.policy)
        envelope = json.loads(self.signature_path.read_text(encoding="utf-8"))
        envelope["policyBundleHash"] = "0" * 64
        self.signature_path.write_bytes(canonical_json(envelope))
        with self.assertRaises(ServiceError) as caught:
            self.engine()
        self.assertEqual("POLICY_SIGNATURE_INVALID", caught.exception.code)

    def test_threshold_duplicate_and_unknown_signers_fail(self):
        self.write_signed_policy(self.policy, ("dev-builder",))
        with self.assertRaises(ServiceError) as caught:
            self.engine()
        self.assertEqual("POLICY_SIGNATURE_INVALID", caught.exception.code)

        self.write_signed_policy(self.policy, ("dev-builder", "dev-builder"))
        with self.assertRaises(ServiceError) as caught:
            self.engine()
        self.assertEqual("POLICY_SIGNATURE_INVALID", caught.exception.code)

        envelope = json.loads(self.signature_path.read_text(encoding="utf-8"))
        envelope["signatures"][0]["keyId"] = "unknown"
        self.signature_path.write_bytes(canonical_json(envelope))
        with self.assertRaises(ServiceError) as caught:
            self.engine()
        self.assertEqual("POLICY_SIGNATURE_INVALID", caught.exception.code)

    def test_invalid_signature_and_duplicate_json_fail_closed(self):
        envelope = json.loads(self.signature_path.read_text(encoding="utf-8"))
        envelope["signatures"][0]["signature"] = base64.b64encode(b"invalid").decode("ascii")
        self.signature_path.write_bytes(canonical_json(envelope))
        with self.assertRaises(ServiceError) as caught:
            self.engine()
        self.assertEqual("POLICY_SIGNATURE_INVALID", caught.exception.code)

        self.policy_path.write_text('{"schemaVersion":1,"schemaVersion":1,"environments":{}}', encoding="utf-8")
        with self.assertRaises(ServiceError) as caught:
            self.engine()
        self.assertEqual("POLICY_UNAVAILABLE", caught.exception.code)


if __name__ == "__main__":
    unittest.main()
