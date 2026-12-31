from __future__ import annotations

import base64
import hashlib
import http.client
import json
from pathlib import Path
import ssl
import threading
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from m2pqc.errors import ServiceError
from m2pqc.models import canonical_json
from m2pqc.policy import POLICY_SIGNATURE_DOMAIN
from m2pqc.remote_verifier import RemoteIndependentVerifier, create_verifier_server
from m2pqc.verification import signing_message

from .helpers import Harness
from .tls_fixtures import make_test_certificate


class RemoteVerifierTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ca_cert = make_test_certificate(self.ca_key, self.ca_key, "M2PQC Verifier Test CA", "M2PQC Verifier Test CA", ca=True)
        self.ca_path = self._write_cert("verifier-ca.pem", self.ca_cert)
        server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        client_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        server_cert = make_test_certificate(self.ca_key, server_key, "M2PQC Verifier Test CA", "127.0.0.1", server=True)
        client_cert = make_test_certificate(self.ca_key, client_key, "M2PQC Verifier Test CA", "signing-worker")
        self.server_cert = self._write_cert("verifier-server.pem", server_cert)
        self.server_key = self._write_key("verifier-server-key.pem", server_key)
        self.client_cert = self._write_cert("verifier-client.pem", client_cert)
        self.client_key = self._write_key("verifier-client-key.pem", client_key)

        builder_public = self.h.root / "verifier-builder-public.pem"
        builder_raw = self.h.hsm.public_key("dev-builder")
        builder_public.write_bytes(builder_raw)
        artifact_public = self.h.root / "verifier-artifact-public.pem"
        artifact_raw = self.h.hsm.public_key("dev-artifact-signing")
        artifact_public.write_bytes(artifact_raw)
        policy_signer = self.h.root / "verifier-policy-public.pem"
        policy_raw = self.h.hsm.public_key("dev-receipt")
        policy_signer.write_bytes(policy_raw)
        policy_signature = self.h.root / "verifier-policy-signatures.json"
        self._sign_policy(policy_signature)
        config = {
            "verifierId": "remote-verifier-test",
            "deploymentMode": "development",
            "artifactRoot": str(self.h.artifacts),
            "artifactPublicKeyFile": str(artifact_public),
            "artifactPublicKeySha256": hashlib.sha256(artifact_raw).hexdigest(),
            "trustedBuilders": {
                "dev-builder": {"publicKeyFile": str(builder_public), "publicKeySha256": hashlib.sha256(builder_raw).hexdigest()},
            },
            "policyFile": str(self.h.policy_path),
            "policySecurity": {
                "signatureFile": str(policy_signature),
                "requiredSignatures": 2,
                "trustedSigners": {
                    "dev-builder": {"publicKeyFile": str(builder_public), "publicKeySha256": hashlib.sha256(builder_raw).hexdigest()},
                    "dev-receipt": {"publicKeyFile": str(policy_signer), "publicKeySha256": hashlib.sha256(policy_raw).hexdigest()},
                },
            },
            "tls": {
                "certificateFile": str(self.server_cert), "privateKeyFile": str(self.server_key),
                "clientCaFile": str(self.ca_path),
            },
        }
        config_path = self.h.root / "verifier.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")
        self.server = create_verifier_server("127.0.0.1", 0, config_path)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.remote = RemoteIndependentVerifier(
            "remote-verifier-test", f"https://127.0.0.1:{self.server.server_address[1]}",
            self.ca_path, self.client_cert, self.client_key,
        )
        self.remote.context.verify_flags |= ssl.VERIFY_X509_STRICT

    def tearDown(self):
        self.server.shutdown()
        self.thread.join(timeout=5)
        self.server.server_close()
        self.h.close()

    def _sign_policy(self, path: Path):
        policy = json.loads(self.h.policy_path.read_text(encoding="utf-8"))
        bundle_hash = hashlib.sha256(b"M2PQC-POLICY-V1\0" + canonical_json(policy)).hexdigest()
        value = {
            "policyBundleHash": bundle_hash,
            "signatures": [
                {
                    "keyId": key_id, "algorithm": "Ed25519",
                    "signature": base64.b64encode(
                        self.h.hsm.sign(key_id, POLICY_SIGNATURE_DOMAIN + canonical_json(policy), "Ed25519")
                    ).decode("ascii"),
                }
                for key_id in ("dev-builder", "dev-receipt")
            ],
        }
        path.write_bytes(canonical_json(value))

    def _write_cert(self, name, certificate):
        path = self.h.root / name
        path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        return path

    def _write_key(self, name, key):
        path = self.h.root / name
        path.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
        ))
        return path

    def test_complete_flow_uses_remote_verifier_and_independent_reread(self):
        self.h.service.verifier = self.remote
        completed = self.h.completed()
        self.assertEqual("completed", completed.state)
        receipt = self.h.service.receipt(self.h.requester, completed.id)
        self.assertTrue(receipt["checks"]["signature"])

        request = self.h.create()
        signature = self.h.hsm.sign("dev-artifact-signing", signing_message(request), "Ed25519")
        checks = self.remote.verify(request, b"caller-supplied-bytes-are-not-authoritative", signature)
        self.assertTrue(checks["artifactDigest"])
        self.assertFalse(hasattr(self.server.app, "hsm"))

    def test_wrong_signer_and_artifact_substitution_are_rejected(self):
        request = self.h.create()
        wrong_signature = self.h.hsm.sign("dev-builder", signing_message(request), "Ed25519")
        with self.assertRaises(ServiceError) as caught:
            self.remote.verify(request, b"", wrong_signature)
        self.assertEqual("OUTPUT_SIGNATURE_INVALID", caught.exception.code)

        signature = self.h.hsm.sign("dev-artifact-signing", signing_message(request), "Ed25519")
        artifact = self.h.artifacts / "artifact.bin"
        original = artifact.read_bytes()
        artifact.write_bytes(b"X" * len(original))
        with self.assertRaises(ServiceError) as caught:
            self.remote.verify(request, original, signature)
        self.assertEqual("ARTIFACT_DIGEST_MISMATCH", caught.exception.code)

    def test_policy_tampering_blocks_remote_verification(self):
        request = self.h.create()
        signature = self.h.hsm.sign("dev-artifact-signing", signing_message(request), "Ed25519")
        policy = json.loads(self.h.policy_path.read_text(encoding="utf-8"))
        policy["bundleVersion"] = "tampered-remote-policy"
        self.h.policy_path.write_bytes(canonical_json(policy))
        with self.assertRaises(ServiceError) as caught:
            self.remote.verify(request, b"", signature)
        self.assertEqual("POLICY_SIGNATURE_INVALID", caught.exception.code)
        self.assertTrue(caught.exception.retryable)

    def test_mtls_client_certificate_is_required(self):
        context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(self.ca_path))
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        connection = http.client.HTTPSConnection("127.0.0.1", self.server.server_address[1], timeout=5, context=context)
        try:
            with self.assertRaises((ssl.SSLError, http.client.HTTPException, ConnectionError, OSError)):
                connection.request("GET", "/health/live")
                response = connection.getresponse()
                if response.status == 200:
                    raise AssertionError("unauthenticated client reached verifier")
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
