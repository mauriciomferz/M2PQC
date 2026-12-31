from __future__ import annotations

import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest
import uuid

from m2pqc.http_api import create_server
from m2pqc.witness import verify_witness_record

from .helpers import TEST_TEMP_ROOT, certificate_body, policy_document, signing_body


class HttpApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="m2pqc-http-test-", dir=TEST_TEMP_ROOT)
        self.root = Path(self.temporary.name)
        (self.root / "config").mkdir()
        (self.root / "config" / "policy.json").write_text(json.dumps(policy_document()), encoding="utf-8")
        self.server = create_server(self.root, 0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=5)
        self.server.server_close()
        self.temporary.cleanup()

    def request(self, method, path, body=None, token="token-dev-ci", idempotency=None, etag=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if body is not None:
            body = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if idempotency:
            headers["Idempotency-Key"] = idempotency
        if etag is not None:
            headers["If-Match"] = f'"{etag}"'
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        payload = json.loads(response.read())
        result = (response.status, dict(response.headers), payload)
        connection.close()
        return result

    def test_http_end_to_end_and_authentication(self):
        app = self.server.app
        body = signing_body(app.resolver.root, app.hsm)
        key = f"http-create-{uuid.uuid4().hex}"
        status, headers, created = self.request("POST", "/v1/signing-requests", body, idempotency=key)
        self.assertEqual(202, status, created)
        self.assertEqual("pending-approval", created["state"])
        self.assertEqual("demo-project", created["project"])
        self.assertEqual('"1"', headers["ETag"])

        for token in ("token-dev-approver-1", "token-dev-approver-2"):
            decision = {
                "expectedRequestHash": created["requestHash"],
                "expectedVersion": created["version"],
                "decision": "approve",
                "reason": "HTTP integration approval",
            }
            status, _, created = self.request(
                "POST", f"/v1/signing-requests/{created['id']}/approvals", decision,
                token=token, idempotency=f"http-decision-{uuid.uuid4().hex}", etag=created["version"],
            )
            self.assertEqual(200, status, created)
        self.assertEqual("completed", created["state"], created.get("failureCode"))

        status, _, receipt = self.request("GET", f"/v1/signing-requests/{created['id']}/receipt")
        self.assertEqual(200, status, receipt)
        self.assertEqual("verified", receipt["verificationResult"])

        status, _, replay = self.request("POST", "/v1/signing-requests", body, idempotency=key)
        self.assertEqual(202, status)
        self.assertEqual(created["id"], replay["id"])

        status, _, problem = self.request("GET", f"/v1/signing-requests/{created['id']}", token=None)
        self.assertEqual(401, status)
        self.assertEqual("AUTHENTICATION_REQUIRED", problem["code"])

    def test_certificate_enrollment_renewal_revocation_and_crl_routes(self):
        body, _ = certificate_body()
        status, _, created = self.request(
            "POST", "/v1/certificate-requests", body, idempotency=f"http-cert-create-{uuid.uuid4().hex}",
        )
        self.assertEqual(202, status, created)
        for token in ("token-dev-approver-1", "token-dev-approver-2"):
            status, _, created = self.request(
                "POST", f"/v1/certificates/{created['id']}/approvals", {
                    "expectedRequestHash": created["requestHash"], "expectedVersion": created["version"],
                    "decision": "approve", "reason": "HTTP certificate approval",
                }, token=token, idempotency=f"http-cert-decision-{uuid.uuid4().hex}", etag=created["version"],
            )
            self.assertEqual(200, status, created)
        self.assertEqual("issued", created["state"], created.get("failureCode"))

        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request("GET", f"/v1/certificates/{created['id']}/bundle", headers={"Authorization": "Bearer token-dev-ci"})
        response = connection.getresponse()
        pem = response.read().decode("ascii")
        self.assertEqual(200, response.status)
        self.assertEqual("application/pem-certificate-chain", response.getheader("Content-Type"))
        self.assertIn("BEGIN CERTIFICATE", pem)
        self.assertNotIn("PRIVATE KEY", pem)
        connection.close()

        status, _, problem = self.request(
            "POST", f"/v1/certificates/{created['id']}/renewal", {
                "publicKey": body["publicKey"], "expectedRequestHash": created["requestHash"],
            }, idempotency=f"http-cert-old-key-{uuid.uuid4().hex}", etag=created["version"],
        )
        self.assertEqual(422, status, problem)
        self.assertEqual("RENEWAL_NEW_KEY_REQUIRED", problem["code"])
        replacement, _ = certificate_body()
        status, _, renewal = self.request(
            "POST", f"/v1/certificates/{created['id']}/renewal", {
                "publicKey": replacement["publicKey"], "expectedRequestHash": created["requestHash"],
            }, idempotency=f"http-cert-renew-{uuid.uuid4().hex}", etag=created["version"],
        )
        self.assertEqual(202, status, renewal)
        self.assertEqual(created["id"], renewal["predecessorId"])

        status, _, revoked = self.request(
            "POST", f"/v1/certificates/{created['id']}/revocation", {
                "reason": "superseded", "detail": "replacement enrollment created",
            }, token="token-dev-revoker", idempotency=f"http-cert-revoke-{uuid.uuid4().hex}", etag=created["version"],
        )
        self.assertEqual(202, status, revoked)
        self.assertEqual("revoked", revoked["state"], revoked.get("revocation"))
        status, _, current = self.request("GET", "/v1/certificate-authorities/development-ca/crl")
        self.assertEqual(200, status, current)
        self.assertEqual(1, current["crlNumber"])
        self.assertTrue(current["crl"])

    def test_audit_checkpoint_and_inclusion_proof_routes(self):
        app = self.server.app
        body = signing_body(app.resolver.root, app.hsm)
        status, _, created = self.request(
            "POST", "/v1/signing-requests", body,
            idempotency=f"http-audit-create-{uuid.uuid4().hex}",
        )
        self.assertEqual(202, status, created)
        for token in ("token-dev-approver-1", "token-dev-approver-2"):
            decision = {
                "expectedRequestHash": created["requestHash"],
                "expectedVersion": created["version"],
                "decision": "approve",
                "reason": "HTTP audit integration approval",
            }
            status, _, created = self.request(
                "POST", f"/v1/signing-requests/{created['id']}/approvals", decision,
                token=token, idempotency=f"http-audit-decision-{uuid.uuid4().hex}", etag=created["version"],
            )
            self.assertEqual(200, status, created)
        self.assertEqual("completed", created["state"], created.get("failureCode"))

        status, _, page = self.request(
            "GET", "/v1/audit/events?eventType=signing.output.verified&outcome=success",
            token="token-dev-approver-1",
        )
        self.assertEqual(200, status, page)
        self.assertEqual(1, len(page["events"]))
        event = page["events"][0]
        self.assertEqual(created["id"], event["requestId"])
        self.assertNotIn("tenantId", event)

        status, _, checkpoint = self.request(
            "GET", f"/v1/transparency/checkpoints/{event['checkpointId']}",
            token="token-dev-approver-1",
        )
        self.assertEqual(200, status, checkpoint)
        self.assertEqual(2, checkpoint["witnessThreshold"])
        self.assertEqual(2, len(checkpoint["witnesses"]))
        for record in checkpoint["witnesses"]:
            witness = next(item for item in app.witnesses if item.witness_id == record["witnessId"])
            self.assertTrue(verify_witness_record(record, checkpoint, witness.public_key()))

        status, _, latest = self.request(
            "GET", "/v1/transparency/checkpoints/latest", token="token-dev-approver-1",
        )
        self.assertEqual(200, status, latest)
        self.assertGreaterEqual(latest["treeSize"], checkpoint["treeSize"])

        status, _, consistency = self.request(
            "GET",
            f"/v1/transparency/consistency-proofs?fromCheckpointId={checkpoint['id']}&toCheckpointId={latest['id']}",
            token="token-dev-approver-1",
        )
        self.assertEqual(200, status, consistency)
        self.assertTrue(app.transparency.verify_consistency(
            consistency, checkpoint["rootHash"], latest["rootHash"],
        ))

        status, _, proof = self.request(
            "GET", f"/v1/transparency/inclusion-proofs?leafHash={event['leafHash']}&checkpointId={event['checkpointId']}",
            token="token-dev-approver-1",
        )
        self.assertEqual(200, status, proof)
        self.assertTrue(app.transparency.verify_inclusion(proof, checkpoint["rootHash"]))

        status, _, problem = self.request("GET", "/v1/audit/events")
        self.assertEqual(403, status)
        self.assertEqual("AUDIT_READER_ROLE_REQUIRED", problem["code"])

    def test_malformed_audit_cursor_is_a_client_error(self):
        for cursor in ("a", "%21%21%21", "LTE"):
            with self.subTest(cursor=cursor):
                status, _, problem = self.request(
                    "GET", f"/v1/audit/events?cursor={cursor}", token="token-dev-approver-1",
                )
                self.assertEqual(400, status)
                self.assertEqual("INVALID_CURSOR", problem["code"])
                self.assertNotIn("traceback", json.dumps(problem).lower())

    def test_security_denials_are_redacted_witnessed_and_scoped(self):
        app = self.server.app
        body = signing_body(app.resolver.root, app.hsm)
        body["project"] = "other-project"
        status, _, problem = self.request(
            "POST", "/v1/signing-requests", body, idempotency=f"http-denied-{uuid.uuid4().hex}",
        )
        self.assertEqual(403, status)
        self.assertEqual("SCOPE_DENIED", problem["code"])
        status, _, _ = self.request("GET", "/v1/audit/events?cursor=a", token="token-dev-approver-1")
        self.assertEqual(400, status)
        status, _, problem = self.request("GET", "/v1/signing-requests/sgn_unknown", token=None)
        self.assertEqual(401, status)

        status, _, page = self.request(
            "GET", "/v1/audit/events?eventType=security.access.denied&outcome=denied",
            token="token-dev-approver-1",
        )
        self.assertEqual(200, status, page)
        reasons = {event["details"]["reasonCode"] for event in page["events"]}
        self.assertEqual({"SCOPE_DENIED", "INVALID_CURSOR"}, reasons)
        for event in page["events"]:
            serialized = json.dumps(event)
            self.assertNotIn("token-dev", serialized)
            self.assertNotIn("other-project", serialized)
            self.assertNotIn("artifact.bin", serialized)
            checkpoint = app.transparency.checkpoint(event["checkpointId"])
            self.assertEqual(2, len(checkpoint["witnesses"]))

        anonymous = app.repository.list_published_audit(
            "_unauthenticated", projects=frozenset({"placeholder"}),
        )
        self.assertEqual(1, len(anonymous))
        self.assertEqual("AUTHENTICATION_REQUIRED", anonymous[0]["details"]["reasonCode"])
        self.assertEqual("anonymous", anonymous[0]["actor"]["id"])

    def test_denial_response_survives_audit_outage_and_recovers(self):
        app = self.server.app
        original = app.audit.publish_all

        def unavailable():
            raise RuntimeError("simulated audit outage")

        app.audit.publish_all = unavailable
        try:
            status, _, problem = self.request("POST", "/v1/signing-requests", {})
            self.assertEqual(400, status)
            self.assertEqual("IDEMPOTENCY_KEY_REQUIRED", problem["code"])
            pending = app.repository.pending_audit()
            self.assertEqual(1, len(pending))
            self.assertEqual("security.access.denied", pending[0]["eventType"])
        finally:
            app.audit.publish_all = original
        published = app.audit.publish_all()
        self.assertEqual(1, len(published))
        self.assertEqual("security.access.denied", published[0]["eventType"])
        self.assertEqual(2, len(published[0]["checkpoint"]["witnesses"]))

    def test_health_and_required_headers(self):
        status, _, health = self.request("GET", "/health/ready", token=None)
        self.assertEqual(200, status)
        self.assertEqual("pass", health["status"])
        status, _, problem = self.request("POST", "/v1/signing-requests", {})
        self.assertEqual(400, status)
        self.assertEqual("IDEMPOTENCY_KEY_REQUIRED", problem["code"])
        self.assertNotIn("traceback", json.dumps(problem).lower())


if __name__ == "__main__":
    unittest.main()
