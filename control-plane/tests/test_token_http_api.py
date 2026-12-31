from __future__ import annotations

import base64
from contextlib import redirect_stdout
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import threading
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from m2pqc.http_api import create_server
from m2pqc.pqc_token import derive_key_id, prepare_token, public_key_document
from m2pqc.softhsm_vault import SoftHSMTokenVault
from m2pqc.token_service import TokenLifecycleService

from .helpers import TEST_TEMP_ROOT, policy_document


ISSUER = "https://tokens.m2pqc.test"
AUDIENCE = "payments-api"
NOW = 1_800_000_000


def _test_signature(public: bytes, message: bytes) -> bytes:
    material = hashlib.sha512(b"M2PQC-TEST-ONLY-PQC\x00" + public + message).digest()
    return (material * 52)[:3309]


class InMemoryTestVault:
    """Real compact token/classical signatures with a deterministic PQC test double."""

    def __init__(self) -> None:
        self.private = Ed25519PrivateKey.generate()
        classical = self.private.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self.pqc_public = secrets.token_bytes(1974)
        self.document = public_key_document(
            derive_key_id(classical, self.pqc_public), classical, self.pqc_public,
        )

    def public_document(self):
        return self.document

    @staticmethod
    def pqc_verify(public: bytes, message: bytes, signature: bytes) -> bool:
        return secrets.compare_digest(_test_signature(public, message), signature)

    def issue(self, *, subject, issuer, audience, lifetime_seconds, now, token_id):
        prepared = prepare_token(
            self.document["keyId"], subject=subject, issuer=issuer, audience=audience,
            lifetime_seconds=lifetime_seconds, now=now, token_id=token_id,
        )
        classical = self.private.sign(prepared.classical_message)
        pqc = _test_signature(self.pqc_public, prepared.pqc_message)
        return prepared.encode(classical, pqc)


class TokenHttpTestSupport:
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="m2pqc-token-http-test-", dir=TEST_TEMP_ROOT)
        self.root = Path(self.temporary.name)
        (self.root / "config").mkdir()
        (self.root / "config" / "policy.json").write_text(json.dumps(policy_document()), encoding="utf-8")
        self.clock = [NOW]
        self.vault = InMemoryTestVault()
        self.server = None
        self.thread = None
        self._start()

    def _service(self, app, **overrides):
        return TokenLifecycleService(
            app.repository, self.vault, issuer=ISSUER, audience=AUDIENCE,
            default_lifetime_seconds=60, max_lifetime_seconds=3600,
            clock=lambda: self.clock[0], pqc_verify=self.vault.pqc_verify,
            **overrides,
        )

    def _start(self) -> None:
        self.server = create_server(self.root, 0)
        self.server.app.token_service = self._service(self.server.app)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def _stop(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=5)
        self.server.server_close()

    def tearDown(self) -> None:
        self._stop()
        self.temporary.cleanup()

    def request(self, method, path, body=None, identity="token-dev-ci", etag=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {}
        if identity:
            headers["Authorization"] = f"Bearer {identity}"
        if body is not None:
            body = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if etag is not None:
            headers["If-Match"] = f'"{etag}"'
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        payload = json.loads(response.read())
        result = response.status, dict(response.headers), payload
        connection.close()
        return result

    def issue(self, lifetime=60, identity="token-dev-ci"):
        status, headers, payload = self.request(
            "POST", "/v1/pqc-tokens", {"lifetimeSeconds": lifetime}, identity=identity,
        )
        self.assertEqual(201, status, payload)
        self.assertEqual('"1"', headers["ETag"])
        return payload

class TokenHttpTests(TokenHttpTestSupport, unittest.TestCase):
    def test_authentication_roles_server_claims_and_no_bearer_persistence(self):
        status, _, problem = self.request("POST", "/v1/pqc-tokens", {}, identity=None)
        self.assertEqual(401, status)
        self.assertEqual("AUTHENTICATION_REQUIRED", problem["code"])
        status, _, problem = self.request("POST", "/v1/pqc-tokens", {}, identity="token-dev-approver-1")
        self.assertEqual(403, status)
        self.assertEqual("TOKEN_ROLE_REQUIRED", problem["code"])
        status, _, problem = self.request(
            "POST", "/v1/pqc-tokens", {"subject": "attacker", "issuer": "https://attacker.invalid"},
        )
        self.assertEqual(400, status)
        self.assertEqual("TOKEN_REQUEST_INVALID", problem["code"])

        output = io.StringIO()
        with redirect_stdout(output):
            issued = self.issue()
        self.assertEqual("dev-ci", issued["subject"])
        self.assertEqual(ISSUER, issued["issuer"])
        self.assertEqual(AUDIENCE, issued["audience"])
        self.assertEqual("active", issued["state"])
        self.assertEqual("hybrid", issued["mode"])
        token = issued["token"]
        self.assertNotIn(token, output.getvalue())
        self.assertNotIn(token.encode("ascii"), (self.root / "var" / "control-plane.db").read_bytes())
        with sqlite3.connect(self.root / "var" / "control-plane.db") as connection:
            stored = connection.execute("SELECT payload_json FROM audit_queue WHERE aggregate_id=?", (issued["jti"],)).fetchall()
            columns = connection.execute("PRAGMA table_info(pqc_tokens)").fetchall()
        self.assertTrue(stored)
        self.assertNotIn(token, json.dumps(stored))
        self.assertNotIn("token", [row[1] for row in columns])

    def test_consuming_verification_replay_introspection_and_real_restart(self):
        issued = self.issue()
        token = issued["token"]
        status, headers, introspected = self.request("POST", "/v1/pqc-tokens/introspect", {"token": token})
        self.assertEqual(200, status, introspected)
        self.assertTrue(introspected["active"])
        self.assertEqual("active", introspected["state"])

        self._stop()
        self._start()

        status, headers, verified = self.request("POST", "/v1/pqc-tokens/verify", {"token": token})
        self.assertEqual(200, status, verified)
        self.assertTrue(verified["verified"])
        self.assertEqual("consumed", verified["state"])
        self.assertEqual('"2"', headers["ETag"])
        status, _, replay = self.request("POST", "/v1/pqc-tokens/verify", {"token": token})
        self.assertEqual(409, status)
        self.assertEqual("TOKEN_REPLAYED", replay["code"])
        self.assertEqual("consumed", replay["currentState"])
        status, _, reconciled = self.request("POST", "/v1/pqc-tokens/introspect", {"token": token})
        self.assertEqual(200, status)
        self.assertFalse(reconciled["active"])
        self.assertEqual("consumed", reconciled["state"])

    def test_revocation_wins_and_tenant_isolation_does_not_leak(self):
        issued = self.issue()
        token = issued["token"]
        for path, identity in (
            ("/v1/pqc-tokens/verify", "token-dev-other-ci"),
            ("/v1/pqc-tokens/introspect", "token-dev-other-ci"),
        ):
            status, _, problem = self.request("POST", path, {"token": token}, identity=identity)
            self.assertEqual(404, status)
            self.assertEqual("TOKEN_NOT_FOUND", problem["code"])
        status, _, problem = self.request(
            "POST", f"/v1/pqc-tokens/{issued['jti']}/revocation", {"reason": "superseded"},
            identity="token-dev-other-ci", etag=1,
        )
        self.assertEqual(404, status)
        status, _, problem = self.request(
            "POST", f"/v1/pqc-tokens/{issued['jti']}/revocation", {"reason": "superseded"},
            identity="token-dev-ci", etag=1,
        )
        self.assertEqual(403, status)
        self.assertEqual("TOKEN_ROLE_REQUIRED", problem["code"])

        status, headers, revoked = self.request(
            "POST", f"/v1/pqc-tokens/{issued['jti']}/revocation", {"reason": "superseded"},
            identity="token-dev-revoker", etag=1,
        )
        self.assertEqual(200, status, revoked)
        self.assertEqual("revoked", revoked["state"])
        self.assertEqual("superseded", revoked["revocationReason"])
        self.assertEqual('"2"', headers["ETag"])
        status, _, problem = self.request("POST", "/v1/pqc-tokens/verify", {"token": token})
        self.assertEqual(409, status)
        self.assertEqual("TOKEN_REVOKED", problem["code"])
        status, _, current = self.request(
            "POST", "/v1/pqc-tokens/introspect", {"token": token}, identity="token-dev-revoker",
        )
        self.assertEqual(200, status)
        self.assertFalse(current["active"])
        self.assertEqual("revoked", current["state"])
        status, _, stale = self.request(
            "POST", f"/v1/pqc-tokens/{issued['jti']}/revocation", {"reason": "superseded"},
            identity="token-dev-revoker", etag=1,
        )
        self.assertEqual(412, status)
        self.assertEqual("VERSION_CONFLICT", stale["code"])

    def test_concurrent_verification_has_exactly_one_consumer(self):
        self.assertGreaterEqual(self.server.request_queue_size, 8)
        issued = self.issue()
        results = []
        lock = threading.Lock()
        barrier = threading.Barrier(9)

        def consume():
            barrier.wait()
            result = self.request("POST", "/v1/pqc-tokens/verify", {"token": issued["token"]})
            with lock:
                results.append(result)

        threads = [threading.Thread(target=consume) for _ in range(8)]
        for thread in threads:
            thread.start()
        barrier.wait()
        for thread in threads:
            thread.join(timeout=15)
            self.assertFalse(thread.is_alive())
        successes = [payload for status, _, payload in results if status == 200]
        replays = [payload for status, _, payload in results if status == 409]
        self.assertEqual(1, len(successes), results)
        self.assertEqual(7, len(replays), results)
        self.assertTrue(all(item["code"] == "TOKEN_REPLAYED" for item in replays))

    def test_verify_and_revocation_race_has_one_linearizable_winner(self):
        for _iteration in range(6):
            issued = self.issue()
            barrier = threading.Barrier(3)
            results = []
            lock = threading.Lock()

            def verify():
                barrier.wait()
                result = self.request("POST", "/v1/pqc-tokens/verify", {"token": issued["token"]})
                with lock:
                    results.append(("verify", result))

            def revoke():
                barrier.wait()
                result = self.request(
                    "POST", f"/v1/pqc-tokens/{issued['jti']}/revocation", {"reason": "privilege-withdrawn"},
                    identity="token-dev-revoker", etag=1,
                )
                with lock:
                    results.append(("revoke", result))

            threads = [threading.Thread(target=verify), threading.Thread(target=revoke)]
            for thread in threads:
                thread.start()
            barrier.wait()
            for thread in threads:
                thread.join(timeout=15)
            winners = [name for name, (status, _, _) in results if status == 200]
            self.assertEqual(1, len(winners), results)
            status, _, final = self.request("POST", "/v1/pqc-tokens/introspect", {"token": issued["token"]})
            self.assertEqual(200, status)
            self.assertEqual("consumed" if winners == ["verify"] else "revoked", final["state"])

    def test_expiry_duplicate_identifier_and_corrupted_state_fail_closed(self):
        expired = self.issue(lifetime=1)
        self.clock[0] += 2
        status, _, problem = self.request("POST", "/v1/pqc-tokens/verify", {"token": expired["token"]})
        self.assertEqual(403, status)
        self.assertEqual("TOKEN_EXPIRED", problem["code"])
        status, _, introspected = self.request("POST", "/v1/pqc-tokens/introspect", {"token": expired["token"]})
        self.assertEqual(200, status)
        self.assertFalse(introspected["active"])
        self.assertEqual("expired", introspected["state"])

        self.server.app.token_service = self._service(
            self.server.app, token_id_factory=lambda: "m2pqc-duplicate-identifier",
        )
        first = self.issue()
        status, _, duplicate = self.request("POST", "/v1/pqc-tokens", {})
        self.assertEqual(409, status)
        self.assertEqual("TOKEN_ALREADY_REGISTERED", duplicate["code"])
        with sqlite3.connect(self.root / "var" / "control-plane.db") as connection:
            connection.execute("UPDATE pqc_tokens SET state='corrupted' WHERE jti=?", (first["jti"],))
            connection.commit()
        status, _, problem = self.request("POST", "/v1/pqc-tokens/verify", {"token": first["token"]})
        self.assertEqual(503, status)
        self.assertEqual("TOKEN_STATE_INVALID", problem["code"])


@unittest.skipUnless(os.environ.get("M2PQC_TEST_SOFTHSM") == "YES", "Set M2PQC_TEST_SOFTHSM=YES for real SoftHSM tests")
class SoftHSMTokenHttpTests(TokenHttpTestSupport, unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="m2pqc-real-token-http-test-", dir=TEST_TEMP_ROOT)
        self.root = Path(self.temporary.name)
        (self.root / "config").mkdir()
        (self.root / "config" / "policy.json").write_text(json.dumps(policy_document()), encoding="utf-8")
        self.clock = [NOW]
        self.server = None
        self.thread = None
        self._start()

    def _start(self) -> None:
        # Exercise the actual development composition root: first use initializes
        # the persistent SoftHSM vault and a restart reopens the same vault/database.
        self.server = create_server(self.root, 0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def test_real_softhsm_issue_restart_consume_and_revoke(self):
        issued = self.issue()
        self._stop()
        self._start()
        status, _, verified = self.request("POST", "/v1/pqc-tokens/verify", {"token": issued["token"]})
        self.assertEqual(200, status, verified)
        status, _, replay = self.request("POST", "/v1/pqc-tokens/verify", {"token": issued["token"]})
        self.assertEqual(409, status)
        self.assertEqual("TOKEN_REPLAYED", replay["code"])
        second = self.issue()
        status, _, revoked = self.request(
            "POST", f"/v1/pqc-tokens/{second['jti']}/revocation", {"reason": "key-compromise"},
            identity="token-dev-revoker", etag=1,
        )
        self.assertEqual(200, status, revoked)
        self.assertEqual("revoked", revoked["state"])


if __name__ == "__main__":
    unittest.main()
