from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
from pathlib import Path
import ssl
import tempfile
import threading
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from m2pqc.errors import ServiceError
from m2pqc.evidence import LocalEvidenceStore, S3ImmutableEvidenceStore
from m2pqc.oci_artifacts import OCIArtifactResolver

from .helpers import Harness, TEST_TEMP_ROOT
from .tls_fixtures import make_test_certificate


class _Body:
    def __init__(self, raw: bytes):
        self.raw = raw
    def read(self, maximum=-1):
        return self.raw if maximum < 0 else self.raw[:maximum]


class _FakeS3:
    def __init__(self):
        self.objects = {}
        self.versioned = True
        self.locked = True
    def get_object(self, Bucket, Key):
        if Key not in self.objects:
            raise KeyError(Key)
        item = self.objects[Key]
        return {
            "Body": _Body(item["raw"]), "ContentLength": len(item["raw"]),
            "Metadata": {"sha256": hashlib.sha256(item["raw"]).hexdigest()},
        }
    def put_object(self, **parameters):
        key = parameters["Key"]
        if key in self.objects:
            raise AssertionError("immutable object overwritten")
        self.objects[key] = {"raw": parameters["Body"], "parameters": parameters}
        return {"VersionId": "version-1"} if self.versioned else {}
    def head_object(self, Bucket, Key):
        item = self.objects[Key]
        if not self.locked:
            return {}
        return {
            "ObjectLockMode": "COMPLIANCE",
            "ObjectLockRetainUntilDate": item["parameters"]["ObjectLockRetainUntilDate"],
            "VersionId": "version-1",
        }


class EvidenceStoreTests(unittest.TestCase):
    def setUp(self):
        self.client = _FakeS3()
        self.store = S3ImmutableEvidenceStore("m2pqc-evidence", "tenant/release", 30, self.client)

    def test_compliance_retention_versioning_and_roundtrip(self):
        reference = self.store.put("receipt.json", b'{"verified":true}')
        self.assertEqual("evidence://receipt.json", reference)
        self.assertEqual(b'{"verified":true}', self.store.get("receipt.json"))
        stored = self.client.objects["tenant/release/receipt.json"]
        self.assertEqual("COMPLIANCE", stored["parameters"]["ObjectLockMode"])
        self.assertGreater(stored["parameters"]["ObjectLockRetainUntilDate"], datetime.now(timezone.utc))
        self.assertEqual("receipt.json", self.store.put("receipt.json", b'{"verified":true}').removeprefix("evidence://"))

    def test_unversioned_unlocked_conflicting_and_oversized_objects_fail(self):
        self.client.versioned = False
        with self.assertRaises(ServiceError) as caught:
            self.store.put("receipt.json", b"first")
        self.assertEqual("EVIDENCE_IMMUTABILITY_INVALID", caught.exception.code)
        self.client.versioned = True
        self.client.locked = False
        with self.assertRaises(ServiceError) as caught:
            self.store.get("receipt.json")
        self.assertEqual("EVIDENCE_IMMUTABILITY_INVALID", caught.exception.code)
        self.client.locked = True
        self.store.put("receipt.json", b"first")
        with self.assertRaises(ServiceError) as caught:
            self.store.put("receipt.json", b"different")
        self.assertEqual("EVIDENCE_NAME_CONFLICT", caught.exception.code)
        with self.assertRaises(ServiceError) as caught:
            self.store.get("receipt.json", max_bytes=2)
        self.assertEqual("EVIDENCE_TOO_LARGE", caught.exception.code)

    def test_local_store_is_explicitly_immutable_by_name(self):
        with tempfile.TemporaryDirectory(prefix="m2pqc-evidence-", dir=TEST_TEMP_ROOT) as temporary:
            store = LocalEvidenceStore(Path(temporary))
            store.put("object.json", b"one")
            store.put("object.json", b"one")
            with self.assertRaises(ServiceError) as caught:
                store.put("object.json", b"two")
            self.assertEqual("EVIDENCE_NAME_CONFLICT", caught.exception.code)
            with self.assertRaises(ServiceError):
                store.get("../escape")

    def test_complete_signing_flow_uses_object_lock_store(self):
        harness = Harness()
        try:
            harness.service.evidence = self.store
            completed = harness.completed()
            self.assertEqual("completed", completed.state, completed.failure_code)
            self.assertEqual("verified", harness.service.receipt(harness.requester, completed.id)["verificationResult"])
            self.assertTrue(any(key.endswith(f"{completed.id}.receipt.json") for key in self.client.objects))
        finally:
            harness.close()


class _RegistryHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get("Authorization") != "Bearer registry-test-token":
            self.send_response(401)
            self.end_headers()
            return
        digest = self.path.rsplit("sha256:", 1)[-1]
        if digest == "1" * 64:
            self.send_response(302)
            self.send_header("Location", "https://attacker.invalid/artifact")
            self.end_headers()
            return
        if digest == "4" * 64:
            self.send_response(404)
            self.end_headers()
            return
        content = self.server.content  # type: ignore[attr-defined]
        if digest == "2" * 64:
            content = b"substituted"
        elif digest == "3" * 64:
            content = b"x" * 128
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)
    def log_message(self, format, *args):
        return


class OCIResolverTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="m2pqc-oci-", dir=TEST_TEMP_ROOT)
        self.root = Path(self.temporary.name)
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca = make_test_certificate(ca_key, ca_key, "OCI test CA", "OCI test CA", ca=True)
        server = make_test_certificate(ca_key, server_key, ca.subject, "127.0.0.1", server=True)
        self.ca_path = self.root / "ca.pem"
        self.ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
        cert_path = self.root / "server.pem"
        cert_path.write_bytes(server.public_bytes(serialization.Encoding.PEM))
        key_path = self.root / "server-key.pem"
        key_path.write_bytes(server_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.token_path = self.root / "registry-token"
        self.token_path.write_text("registry-test-token\n")
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _RegistryHandler)
        self.httpd.content = b"test-firmware-image-v1"
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(cert_path, key_path)
        self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.registry = f"127.0.0.1:{self.httpd.server_address[1]}"
        self.resolver = OCIArtifactResolver(
            self.registry, "demo/project", ca_file=self.ca_path, token_file=self.token_path,
        )
        self.resolver.context.verify_flags |= ssl.VERIFY_X509_STRICT

    def tearDown(self):
        self.httpd.shutdown()
        self.thread.join(timeout=5)
        self.httpd.server_close()
        self.temporary.cleanup()

    def reference(self, digest):
        return f"oci://{self.registry}/demo/project@sha256:{digest}"

    def assert_error(self, code, *args):
        with self.assertRaises(ServiceError) as caught:
            self.resolver.read(*args)
        self.assertEqual(code, caught.exception.code)

    def test_pinned_blob_roundtrip_and_source_restrictions(self):
        raw = self.httpd.content
        digest = hashlib.sha256(raw).hexdigest()
        self.assertEqual(raw, self.resolver.read(self.reference(digest), 1024))
        self.assert_error("ARTIFACT_SOURCE_DENIED", self.reference(digest).replace("demo/project", "other/project"), 1024)
        self.assert_error("ARTIFACT_SOURCE_DENIED", self.reference(digest).replace(self.registry, "other.invalid"), 1024)
        self.assert_error("ARTIFACT_SOURCE_DENIED", self.reference(digest).replace("@sha256:" + digest, ":latest"), 1024)

    def test_redirect_digest_substitution_size_and_missing_blob_fail(self):
        self.assert_error("ARTIFACT_REDIRECT_DENIED", self.reference("1" * 64), 1024)
        self.assert_error("ARTIFACT_DIGEST_MISMATCH", self.reference("2" * 64), 1024)
        self.assert_error("ARTIFACT_TOO_LARGE", self.reference("3" * 64), 10)
        self.assert_error("ARTIFACT_UNAVAILABLE", self.reference("4" * 64), 1024)

    def test_registry_authentication_failure_is_safe_and_retryable(self):
        self.token_path.write_text("wrong-token")
        with self.assertRaises(ServiceError) as caught:
            self.resolver.read(self.reference(hashlib.sha256(self.httpd.content).hexdigest()), 1024)
        self.assertEqual("ARTIFACT_ACCESS_DENIED", caught.exception.code)
        self.assertTrue(caught.exception.retryable)
        self.assertNotIn("wrong-token", caught.exception.detail)


if __name__ == "__main__":
    unittest.main()
