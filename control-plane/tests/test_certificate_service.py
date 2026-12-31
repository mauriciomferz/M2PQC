from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from m2pqc.audit import AuditPublisher
from m2pqc.certificate_service import CertificateService
from m2pqc.errors import ServiceError
from m2pqc.hsm import DevelopmentSoftwareHSM
from m2pqc.models import Identity
from m2pqc.policy import PolicyEngine
from m2pqc.repository import SQLiteRepository
from m2pqc.transparency import MerkleTransparencyLog
from m2pqc.witness import DevelopmentWitness
from m2pqc.x509_ops import CertificateAuthority, create_development_ca, issue_x509

from .helpers import TEST_TEMP_ROOT, certificate_body, policy_document


class CertificateLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="m2pqc-cert-service-", dir=TEST_TEMP_ROOT)
        self.root = Path(self.temporary.name)
        self.policy_path = self.root / "policy.json"
        self.policy_path.write_text(json.dumps(policy_document()), encoding="utf-8")
        self.policy = PolicyEngine(self.policy_path)
        self.hsm = DevelopmentSoftwareHSM(self.root / "keys")
        self.ca_pem = create_development_ca(self.hsm, "dev-ca", "Certificate lifecycle test CA")
        self.authority = CertificateAuthority("dev-ca", "Ed25519", self.ca_pem)
        self.repository = SQLiteRepository(self.root / "control-plane.db")
        self.transparency = MerkleTransparencyLog(self.root / "control-plane.db", "certificate-test", required_witnesses=2)
        witnesses = [
            DevelopmentWitness(
                f"certificate-witness-{index}", self.root / f"witness-{index}.json",
                self.hsm.public_key("dev-transparency"),
            ) for index in (1, 2)
        ]
        self.audit = AuditPublisher(
            self.repository, self.transparency,
            lambda payload: self.hsm.sign("dev-transparency", payload, "Ed25519"), witnesses,
        )
        self.requester = Identity.workload(
            "certificate-ci", "tenant-1", {"development"}, {"demo-project"}, roles={"certificate-requester"},
        )
        self.approver1 = Identity.human(
            "certificate-human-1", "tenant-1", {"development"}, {"demo-project"}, roles={"certificate-approver"},
        )
        self.approver2 = Identity.human(
            "certificate-human-2", "tenant-1", {"development"}, {"demo-project"}, roles={"certificate-approver"},
        )
        self.revoker = Identity.human(
            "certificate-revoker", "tenant-1", {"development"}, {"demo-project"}, roles={"certificate-revoker"},
        )
        identities = {item.actor_id: item for item in (self.requester, self.approver1, self.approver2, self.revoker)}
        self.service = CertificateService(
            self.repository, self.policy, self.hsm, {"development-ca": self.authority}, self.root / "evidence",
            identities.__getitem__, self.audit,
        )
        self.counter = 0

    def tearDown(self):
        self.temporary.cleanup()

    def key(self, prefix="certificate"):
        self.counter += 1
        return f"{prefix}-{self.counter}-{uuid.uuid4().hex}"

    def create(self, body=None):
        body = body or certificate_body()[0]
        return self.service.create(self.requester, body, self.key("create"))

    def decide(self, approver, request):
        return self.service.decide(approver, request.id, {
            "expectedRequestHash": request.request_hash, "expectedVersion": request.version,
            "decision": "approve", "reason": "exact certificate request reviewed",
        }, self.key("decide"), request.version)

    def issue(self, body=None):
        request = self.create(body)
        request = self.decide(self.approver1, request)
        request = self.decide(self.approver2, request)
        request = self.service.process(request.id)
        self.assertEqual("issued", request.state, request.failure_code)
        return request

    def assert_error(self, code, callable_, *args):
        with self.assertRaises(ServiceError) as caught:
            callable_(*args)
        self.assertEqual(code, caught.exception.code)
        return caught.exception

    def test_issuance_bundle_and_witnessed_evidence(self):
        request = self.issue()
        bundle = self.service.bundle(self.requester, request.id)
        certificate = x509.load_pem_x509_certificate(bundle["certificatePem"].encode())
        chain = x509.load_pem_x509_certificate(bundle["chainPem"].encode())
        self.assertEqual(request.serial_number, f"{certificate.serial_number:X}")
        self.assertTrue(chain.public_key().verify(certificate.signature, certificate.tbs_certificate_bytes) is None)
        self.assertNotIn("PRIVATE KEY", bundle["certificatePem"] + bundle["chainPem"])
        evidence = self.repository.published_audit_for_aggregate(request.id, "certificate.issuance.verified")
        self.assertIsNotNone(evidence)
        self.assertTrue(evidence["event"]["details"]["proofOfPossessionVerified"])

    def test_invalid_pop_and_malformed_subscriber_input_fail_closed(self):
        body, _ = certificate_body()
        body["publicKey"]["proofOfPossession"]["value"] = base64.b64encode(b"x" * 64).decode()
        self.assert_error("POP_VERIFICATION_FAILED", self.create, body)
        body, _ = certificate_body()
        body["subject"]["dnsNames"] = [{"not": "a-string"}]
        self.assert_error("CERTIFICATE_SUBJECT_INVALID", self.create, body)

    def test_dns_namespace_and_wildcards_cannot_escape_policy(self):
        body, _ = certificate_body(subject={"commonName": "attacker.invalid", "dnsNames": ["attacker.invalid"]})
        self.assert_error("DNS_IDENTITY_DENIED", self.create, body)
        body, _ = certificate_body(subject={"commonName": "*.example.test", "dnsNames": ["*.example.test"]})
        self.assert_error("WILDCARD_IDENTITY_DENIED", self.create, body)

    def test_roles_dual_control_and_duplicate_approvers(self):
        no_role = Identity.workload("no-role", "tenant-1", {"development"}, {"demo-project"}, roles=set())
        self.assert_error("CERTIFICATE_REQUESTER_ROLE_REQUIRED", self.service.create, no_role, certificate_body()[0], self.key())
        request = self.create()
        self.assert_error("HUMAN_APPROVER_REQUIRED", self.decide, self.requester, request)
        first = self.decide(self.approver1, request)
        self.assertEqual("pending-approval", first.state)
        with self.assertRaises(ServiceError) as caught:
            self.service.decide(self.approver1, request.id, {
                "expectedRequestHash": request.request_hash, "expectedVersion": first.version,
                "decision": "approve", "reason": "duplicate approval attempt",
            }, self.key(), first.version)
        self.assertEqual("DUPLICATE_APPROVER", caught.exception.code)
        self.assertEqual("issued", self.issue().state)

    def test_idempotency_replay_and_cross_tenant_access(self):
        body, _ = certificate_body()
        key = self.key("replay")
        first = self.service.create(self.requester, body, key)
        replay = self.service.create(self.requester, copy.deepcopy(body), key)
        self.assertEqual(first.id, replay.id)
        changed, _ = certificate_body()
        self.assert_error("IDEMPOTENCY_CONFLICT", self.service.create, self.requester, changed, key)
        outsider = Identity.human("outsider", "tenant-2", {"development"}, {"demo-project"}, roles={"certificate-approver"})
        self.assert_error("RESOURCE_NOT_FOUND", self.service.get, outsider, first.id)

    def test_policy_change_after_approval_denies_hsm_use(self):
        request = self.create()
        request = self.decide(self.approver1, request)
        request = self.decide(self.approver2, request)
        before = self.hsm.sign_operations.get("dev-ca", 0)
        policy = policy_document()
        policy["bundleVersion"] = "changed-after-approval"
        self.policy_path.write_text(json.dumps(policy))
        failed = self.service.process(request.id)
        self.assertEqual("failed", failed.state)
        self.assertEqual("POLICY_GENERATION_CHANGED", failed.failure_code)
        self.assertEqual(before, self.hsm.sign_operations.get("dev-ca", 0))

    def test_modified_hsm_certificate_output_is_rejected(self):
        request = self.create()
        request = self.decide(self.approver1, request)
        request = self.decide(self.approver2, request)
        from datetime import datetime, timedelta, timezone
        other_key = __import__("cryptography.hazmat.primitives.asymmetric.ed25519", fromlist=["Ed25519PrivateKey"]).Ed25519PrivateKey.generate()
        spki = other_key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        now = datetime.now(timezone.utc)
        rogue = issue_x509(
            self.authority, self.hsm, subject=request.input.subject, usage=request.input.usage,
            subject_public_key_info=spki, not_before=now, not_after=now + timedelta(hours=1), serial=x509.random_serial_number(),
        )
        with mock.patch("m2pqc.certificate_service.issue_x509", return_value=rogue):
            failed = self.service.process(request.id)
        self.assertEqual("failed", failed.state)
        self.assertEqual("CERTIFICATE_OUTPUT_INVALID", failed.failure_code)
        self.assert_error("CERTIFICATE_NOT_READY", self.service.bundle, self.requester, request.id)

    def test_renewal_requires_new_key_and_links_predecessor(self):
        body, old_key = certificate_body()
        predecessor = self.issue(body)
        self.assert_error("RENEWAL_NEW_KEY_REQUIRED", self.service.renew, self.requester, predecessor.id, {
            "publicKey": body["publicKey"], "expectedRequestHash": predecessor.request_hash,
        }, self.key("renew"), predecessor.version)
        new_body, _ = certificate_body()
        renewed = self.service.renew(self.requester, predecessor.id, {
            "publicKey": new_body["publicKey"], "expectedRequestHash": predecessor.request_hash,
        }, self.key("renew"), predecessor.version)
        self.assertEqual(predecessor.id, renewed.predecessor_id)
        self.assertNotEqual(predecessor.input.public_key["subjectPublicKeyInfo"], renewed.input.public_key["subjectPublicKeyInfo"])
        self.assertEqual("issued", self.issue(new_body).state)

    def test_revocation_publishes_verified_crl_with_reason(self):
        request = self.issue()
        requested = self.service.revoke(self.revoker, request.id, {
            "reason": "key-compromise", "detail": "subscriber key compromise confirmed",
        }, self.key("revoke"), request.version)
        self.assertEqual("publishing", requested.revocation["state"])
        revoked = self.service.process_revocation(request.id)
        self.assertEqual("revoked", revoked.state)
        current = self.service.current_crl(self.requester, "development-ca")
        crl = x509.load_der_x509_crl(base64.b64decode(current["crl"]))
        self.assertTrue(crl.is_signature_valid(self.authority.certificate().public_key()))
        self.assertEqual(int(request.serial_number, 16), crl[0].serial_number)
        self.assertEqual(x509.ReasonFlags.key_compromise, crl[0].extensions.get_extension_for_class(x509.CRLReason).value.reason)

    def test_revocation_outage_retries_without_marking_certificate_revoked(self):
        request = self.issue()
        requested = self.service.revoke(self.revoker, request.id, {
            "reason": "superseded", "detail": "replacement certificate issued",
        }, self.key(), request.version)
        original = self.service._publish_crl
        self.service._publish_crl = mock.Mock(side_effect=ServiceError(503, "PUBLISHER_UNAVAILABLE", "test outage", retryable=True))
        try:
            self.assert_error("PUBLISHER_UNAVAILABLE", self.service.process_revocation, request.id)
            pending = self.service.get(self.requester, request.id)
            self.assertEqual("issued", pending.state)
            self.assertEqual("publishing", pending.revocation["state"])
        finally:
            self.service._publish_crl = original
        self.assertEqual("revoked", self.service.process_revocation(request.id).state)

    def test_uncertain_revocation_signing_is_not_retried_automatically(self):
        request = self.issue()
        self.service.revoke(self.revoker, request.id, {
            "reason": "key-compromise", "detail": "uncertain signing test",
        }, self.key(), request.version)
        original = self.hsm.sign
        calls = []
        def uncertain(key_id, message, mechanism):
            if key_id == "dev-ca":
                calls.append(key_id)
                raise RuntimeError("connection lost after signing request")
            return original(key_id, message, mechanism)
        with mock.patch.object(self.hsm, "sign", side_effect=uncertain):
            failed = self.service.process_revocation(request.id)
        self.assertEqual("failed", failed.revocation["state"])
        self.assertEqual(1, len(calls))
        self.assertEqual("issued", failed.state)

    def test_multiple_crls_are_numbered_immutable_and_cumulative(self):
        first = self.issue()
        second = self.issue()
        for request, reason in ((first, "superseded"), (second, "key-compromise")):
            requested = self.service.revoke(self.revoker, request.id, {
                "reason": reason, "detail": "numbered CRL publication test",
            }, self.key(), request.version)
            self.assertEqual("revoked", self.service.process_revocation(request.id).state)
        current = self.service.current_crl(self.requester, "development-ca")
        self.assertEqual(2, current["crlNumber"])
        crl = x509.load_der_x509_crl(base64.b64decode(current["crl"]))
        self.assertEqual({int(first.serial_number, 16), int(second.serial_number, 16)}, {entry.serial_number for entry in crl})
        self.assertTrue(self.service.evidence.get("authority-development-ca.crl-1.der"))
        self.assertTrue(self.service.evidence.get("authority-development-ca.crl-2.der"))

    def test_tampered_stored_bundle_is_not_returned(self):
        request = self.issue()
        path, _ = self.service._certificate_paths(request.id)
        path.write_bytes(self.ca_pem)
        self.assert_error("CERTIFICATE_BUNDLE_INVALID", self.service.bundle, self.requester, request.id)


if __name__ == "__main__":
    unittest.main()
