from __future__ import annotations

import hashlib
import http.client
import json
import os
from contextlib import ExitStack
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

from m2pqc.errors import ServiceError
from m2pqc.hsm import DevelopmentSoftwareHSM
from m2pqc.http_api import Application, DevelopmentServer
from m2pqc.models import Identity, canonical_json
from m2pqc.policy import POLICY_SIGNATURE_DOMAIN
from m2pqc.x509_ops import create_development_ca

from .helpers import TEST_TEMP_ROOT, policy_document


class ProductionRuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="m2pqc-production-test-", dir=TEST_TEMP_ROOT)
        self.root = Path(self.temporary.name)
        (self.root / "config").mkdir()
        policy = policy_document()
        policy["bundleVersion"] = "production-test-v1"
        policy["algorithmProfiles"] = {
            "production-ed25519-test": {
                "developmentOnly": False,
                "mechanism": "Ed25519",
                "signatureFormat": "raw",
                "keyId": "dev-artifact-signing",
            }
        }
        policy["environments"] = {
            "production": {
                **policy["environments"]["development"],
                "trustedBuilders": ["builder-production-test"],
            }
        }
        policy["certificateProfiles"] = {
            "production-server-ed25519-test": {
                **policy["certificateProfiles"]["dev-server-ed25519"],
                "developmentOnly": False,
                "authorityId": "production-ca",
            }
        }
        self.write_policy(policy)
        self.auth_path = self.root / "auth.json"
        self.auth_path.write_text("{}", encoding="utf-8")
        self.hsm_path = self.root / "hsm.json"
        self.hsm_path.write_text("{}", encoding="utf-8")
        self.artifacts = self.root / "artifacts"
        self.evidence = self.root / "evidence"
        self.artifacts.mkdir()
        self.evidence.mkdir()
        self.hsm = DevelopmentSoftwareHSM(self.root / "test-only-keys")
        issuing_certificate = self.root / "issuing-ca.pem"
        issuing_raw = create_development_ca(self.hsm, "dev-ca", "Production runtime test issuing CA")
        issuing_certificate.write_bytes(issuing_raw)
        builder_key = self.root / "builder.pem"
        builder_raw = self.hsm.public_key("dev-builder")
        builder_key.write_bytes(builder_raw)
        policy_value = json.loads((self.root / "config" / "policy.json").read_text(encoding="utf-8"))
        policy_hash = hashlib.sha256(b"M2PQC-POLICY-V1\0" + canonical_json(policy_value)).hexdigest()
        policy_signatures = {
            "policyBundleHash": policy_hash,
            "signatures": [
                {
                    "keyId": key_id,
                    "algorithm": "Ed25519",
                    "signature": __import__("base64").b64encode(
                        self.hsm.sign(key_id, POLICY_SIGNATURE_DOMAIN + canonical_json(policy_value), "Ed25519")
                    ).decode("ascii"),
                }
                for key_id in ("dev-builder", "dev-receipt")
            ],
        }
        signature_file = self.root / "policy-signatures.json"
        signature_file.write_text(json.dumps(policy_signatures), encoding="utf-8")
        receipt_public = self.root / "policy-receipt.pem"
        receipt_raw = self.hsm.public_key("dev-receipt")
        receipt_public.write_bytes(receipt_raw)
        self.runtime = {
            "artifactRoot": str(self.artifacts),
            "artifactResolver": {
                "type": "oci-digest", "registry": "registry.example.invalid", "repository": "demo/project",
            },
            "evidenceStore": {
                "type": "s3-object-lock", "bucket": "m2pqc-test-evidence", "prefix": "production-test",
                "region": "eu-west-1", "retentionDays": 30,
            },
            "evidenceDirectory": str(self.evidence),
            "artifactKeyId": "dev-artifact-signing",
            "certificateAuthorities": {
                "production-ca": {
                    "keyId": "dev-ca", "mechanism": "Ed25519",
                    "certificateFile": str(issuing_certificate),
                    "certificateSha256": hashlib.sha256(issuing_raw).hexdigest(),
                }
            },
            "verifier": {
                "verifierId": "verifier-production-test",
                "url": "https://verifier.example.invalid",
                "caFile": str(builder_key),
                "certificateFile": str(builder_key),
                "privateKeyFile": str(builder_key),
            },
            "policySecurity": {
                "signatureFile": str(signature_file),
                "requiredSignatures": 2,
                "trustedSigners": {
                    "dev-builder": {
                        "publicKeyFile": str(builder_key),
                        "publicKeySha256": hashlib.sha256(builder_raw).hexdigest(),
                    },
                    "dev-receipt": {
                        "publicKeyFile": str(receipt_public),
                        "publicKeySha256": hashlib.sha256(receipt_raw).hexdigest(),
                    },
                },
            },
            "transparencyKeyId": "dev-transparency",
            "transparencyMechanism": "Ed25519",
            "receiptKeyId": "dev-receipt",
            "receiptMechanism": "Ed25519",
            "trustedBuilders": {
                "builder-production-test": {
                    "publicKeyFile": str(builder_key),
                    "publicKeySha256": hashlib.sha256(builder_raw).hexdigest(),
                }
            },
            "logId": "production-test-log",
            "requiredWitnesses": 2,
            "witnesses": [
                {
                    "witnessId": f"witness-{index}",
                    "url": f"https://witness-{index}.example.invalid",
                    "publicKeyFile": str(builder_key),
                    "caFile": str(builder_key),
                    "certificateFile": str(builder_key),
                    "privateKeyFile": str(builder_key),
                }
                for index in (1, 2)
            ],
        }
        self.runtime_path = self.root / "runtime.json"
        self.write_runtime(self.runtime)
        self.environment = {
            "M2PQC_DEPLOYMENT_MODE": "production",
            "M2PQC_AUTH_CONFIG": str(self.auth_path),
            "M2PQC_HSM_CONFIG": str(self.hsm_path),
            "M2PQC_DATABASE_DSN": "postgresql://test-only.invalid/m2pqc",
            "M2PQC_RUNTIME_CONFIG": str(self.runtime_path),
        }
        identity = Identity.workload("ci", "tenant", {"production"}, {"demo-project"})
        auth = mock.Mock()
        auth.lookup.return_value = identity
        self.auth = auth
        self.transparency = mock.Mock()
        self.transparency.required_witnesses = 2

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write_policy(self, value: dict) -> None:
        (self.root / "config" / "policy.json").write_text(json.dumps(value), encoding="utf-8")

    def write_runtime(self, value: dict) -> None:
        self.runtime_path.write_text(json.dumps(value), encoding="utf-8")

    def resign_current_policy(self) -> None:
        policy = json.loads((self.root / "config" / "policy.json").read_text(encoding="utf-8"))
        bundle_hash = hashlib.sha256(b"M2PQC-POLICY-V1\0" + canonical_json(policy)).hexdigest()
        envelope = {
            "policyBundleHash": bundle_hash,
            "signatures": [
                {
                    "keyId": key_id,
                    "algorithm": "Ed25519",
                    "signature": __import__("base64").b64encode(
                        self.hsm.sign(key_id, POLICY_SIGNATURE_DOMAIN + canonical_json(policy), "Ed25519")
                    ).decode("ascii"),
                }
                for key_id in ("dev-builder", "dev-receipt")
            ],
        }
        Path(self.runtime["policySecurity"]["signatureFile"]).write_text(json.dumps(envelope), encoding="utf-8")

    def start(self) -> Application:
        patches = [
            mock.patch("m2pqc.http_api.ProductionAuth.from_config", return_value=self.auth),
            mock.patch("m2pqc.http_api.PKCS11HSM.from_config", return_value=self.hsm),
            mock.patch("m2pqc.http_api.check_postgres_migrations"),
            mock.patch("m2pqc.http_api.PostgresRepository", return_value=mock.Mock()),
            mock.patch("m2pqc.http_api.PostgresTransparencyLog", return_value=self.transparency),
            mock.patch("m2pqc.http_api.RemoteWitness", side_effect=lambda *args: mock.Mock()),
            mock.patch("m2pqc.http_api.RemoteIndependentVerifier", side_effect=lambda *args: mock.Mock()),
            mock.patch("m2pqc.http_api.S3ImmutableEvidenceStore.from_config", return_value=mock.Mock()),
        ]
        with ExitStack() as stack:
            stack.enter_context(mock.patch.dict(os.environ, self.environment, clear=True))
            for patcher in patches:
                stack.enter_context(patcher)
            return Application(self.root)

    def assert_start_failure(self, code: str) -> None:
        with self.assertRaises(ServiceError) as caught:
            self.start()
        self.assertEqual(code, caught.exception.code)

    def test_complete_production_shape_initializes_with_remote_witnesses(self):
        application = self.start()
        self.assertEqual("production", application.mode)
        self.assertEqual(2, len(application.witnesses))
        self.assertFalse(application.service.development_mode)
        self.assertIsNotNone(application.worker)

    def test_missing_configuration_and_invalid_mode_fail_closed(self):
        with mock.patch.dict(os.environ, {"M2PQC_DEPLOYMENT_MODE": "production"}, clear=True):
            with self.assertRaises(ServiceError) as caught:
                Application(self.root)
        self.assertEqual("IDENTITY_NOT_CONFIGURED", caught.exception.code)

        environment = dict(self.environment)
        environment.pop("M2PQC_RUNTIME_CONFIG")
        with mock.patch.dict(os.environ, environment, clear=True), mock.patch(
            "m2pqc.http_api.ProductionAuth.from_config", return_value=mock.Mock(),
        ):
            with self.assertRaises(ServiceError) as caught:
                Application(self.root)
        self.assertEqual("PRODUCTION_CONFIGURATION_REQUIRED", caught.exception.code)

        with mock.patch.dict(os.environ, {"M2PQC_DEPLOYMENT_MODE": "staging"}, clear=True):
            with self.assertRaises(ServiceError) as caught:
                Application(self.root)
        self.assertEqual("DEPLOYMENT_MODE_INVALID", caught.exception.code)

    def test_development_profile_and_multiple_profiles_cannot_start_production(self):
        self.write_policy(policy_document())
        self.resign_current_policy()
        self.assert_start_failure("PRODUCTION_PROFILE_SCOPE_INVALID")

    def test_witness_quorum_and_receipt_verifier_fail_closed(self):
        self.runtime["requiredWitnesses"] = 1
        self.write_runtime(self.runtime)
        self.assert_start_failure("WITNESS_CONFIGURATION_INVALID")

        self.runtime["requiredWitnesses"] = 2
        self.runtime["receiptMechanism"] = "unsupported-mechanism"
        self.write_runtime(self.runtime)
        self.assert_start_failure("PRODUCTION_CONFIGURATION_INVALID")

    def test_production_token_provider_is_disabled_or_explicitly_approved(self):
        application = self.start()
        self.assertIsNone(application._token_settings)
        with self.assertRaises(ServiceError) as caught:
            application.tokens()
        self.assertEqual("TOKEN_SERVICE_NOT_CONFIGURED", caught.exception.code)

        self.runtime["tokenService"] = {
            "provider": "softhsm-local", "vaultRoot": "token-vault",
            "issuer": "https://tokens.example.invalid", "audience": "payments-api",
            "allowSoftwarePQC": False,
        }
        self.write_runtime(self.runtime)
        self.assert_start_failure("TOKEN_SERVICE_CONFIGURATION_INVALID")

        self.runtime["tokenService"]["allowSoftwarePQC"] = True
        self.write_runtime(self.runtime)
        application = self.start()
        self.assertEqual("payments-api", application._token_settings["audience"])
        self.assertEqual(self.root / "token-vault", application._token_settings["vaultRoot"])

    def test_production_approval_never_runs_worker_inline(self):
        application = self.start()
        approved = mock.Mock()
        approved.state = "approved"
        approved.version = 3
        approved.to_dict.return_value = {"id": "sgn_test", "state": "approved", "version": 3}
        application.service = mock.Mock()
        application.service.decide.return_value = approved
        application.worker = mock.Mock()
        application.auth.authenticate.return_value = Identity.workload(
            "ci", "tenant", {"production"}, {"demo-project"},
        )
        server = DevelopmentServer(("127.0.0.1", 0), application)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
            connection.request(
                "POST", "/v1/signing-requests/sgn_test/approvals", body=b"{}",
                headers={
                    "Authorization": "Bearer test-only",
                    "Content-Type": "application/json",
                    "Idempotency-Key": "production-test-key-0001",
                    "If-Match": '"3"',
                },
            )
            response = connection.getresponse()
            self.assertEqual(200, response.status, response.read())
            connection.close()
            application.worker.run_once.assert_not_called()
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()

    def test_worker_loop_recovers_pending_audit_and_stops_cleanly(self):
        application = Application.__new__(Application)
        application.worker = mock.Mock()
        application.audit = mock.Mock()
        stop = threading.Event()

        def work(limit):
            stop.set()
            return [{"eventId": "event", "state": "completed"}]

        application.worker.run_once.side_effect = work
        application.audit.publish_all.return_value = []
        application.run_worker(stop)
        application.worker.run_once.assert_called_once_with(limit=10)
        application.audit.publish_all.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
