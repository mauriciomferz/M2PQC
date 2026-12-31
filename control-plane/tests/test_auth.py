from __future__ import annotations

import base64
import copy
import json
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from m2pqc.auth import (
    JWTSettings, JWTVerifier, PrincipalDirectory, ProductionAuth, _b64url_encode, certificate_sha256,
)
from m2pqc.errors import ServiceError

NOW = 1_800_000_000
ISSUER = "https://identity.example.invalid"
AUDIENCE = "m2pqc-api"


class ProductionAuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        numbers = cls.private.public_key().public_numbers()
        cls.jwk = {
            "kty": "RSA", "kid": "key-1", "use": "sig", "alg": "RS256",
            "n": _b64url_encode(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
            "e": _b64url_encode(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
        }
        cls.directory = PrincipalDirectory.from_dict([
            {
                "actorId": "prod-human", "subject": "human-subject", "clientId": "admin-ui",
                "kind": "human", "tenantId": "tenant-1", "environments": ["production"],
                "projects": ["demo-project"], "roles": ["signing-approver", "audit-reader"],
                "mtlsRequired": False,
            },
            {
                "actorId": "prod-workload", "subject": "ci-subject", "clientId": "ci-client",
                "kind": "workload", "tenantId": "tenant-1", "environments": ["production"],
                "projects": ["demo-project"], "roles": ["signing-requester"], "mtlsRequired": True,
            },
        ])
        cls.settings = JWTSettings(ISSUER, AUDIENCE, frozenset({"RS256"}), 600, 30)
        cls.auth = ProductionAuth(
            JWTVerifier(cls.settings, lambda: {"keys": [cls.jwk]}, clock=lambda: NOW), cls.directory,
        )

    def claims(self, subject="human-subject", client="admin-ui"):
        return {
            "iss": ISSUER, "aud": AUDIENCE, "sub": subject, "azp": client,
            "iat": NOW - 30, "nbf": NOW - 30, "exp": NOW + 300,
        }

    def token(self, claims=None, header=None, key=None):
        protected = {"alg": "RS256", "kid": "key-1", "typ": "JWT", **(header or {})}
        body = self.claims() if claims is None else claims
        encoded_header = _b64url_encode(json.dumps(protected, separators=(",", ":")).encode())
        encoded_claims = _b64url_encode(json.dumps(body, separators=(",", ":")).encode())
        signing_input = f"{encoded_header}.{encoded_claims}".encode("ascii")
        signature = (key or self.private).sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        return f"{encoded_header}.{encoded_claims}.{_b64url_encode(signature)}"

    def workload_token(self, certificate=b"test-certificate"):
        claims = self.claims("ci-subject", "ci-client")
        claims["cnf"] = {"x5t#S256": _b64url_encode(__import__("hashlib").sha256(certificate).digest())}
        return self.token(claims), certificate_sha256(certificate)

    def assert_code(self, code, callable_, *args, **kwargs):
        with self.assertRaises(ServiceError) as caught:
            callable_(*args, **kwargs)
        self.assertEqual(code, caught.exception.code)

    def test_valid_human_and_certificate_bound_workload(self):
        human = self.auth.authenticate("Bearer " + self.token())
        self.assertEqual("prod-human", human.actor_id)
        self.assertEqual(frozenset({"signing-approver", "audit-reader"}), human.roles)
        token, certificate_hash = self.workload_token()
        workload = self.auth.authenticate("Bearer " + token, certificate_hash)
        self.assertEqual("prod-workload", workload.actor_id)
        self.assertEqual(frozenset({"signing-requester"}), workload.roles)
        self.assertEqual("prod-workload", self.auth.lookup("prod-workload").actor_id)

    def test_server_owned_scope_ignores_token_scope_claims(self):
        claims = self.claims()
        claims.update({"tenantId": "attacker", "projects": ["other"], "roles": ["admin"]})
        identity = self.auth.authenticate("Bearer " + self.token(claims))
        self.assertEqual("tenant-1", identity.tenant_id)
        self.assertEqual(frozenset({"demo-project"}), identity.projects)
        self.assertNotIn("admin", identity.roles)
        self.assert_code(
            "PRINCIPAL_NOT_AUTHORIZED", self.auth.authenticate,
            "Bearer " + self.token(self.claims("unknown-subject")),
        )

    def test_invalid_issuer_audience_time_algorithm_key_and_signature_fail(self):
        cases = []
        for name, changes in (
            ("issuer", {"iss": "https://attacker.invalid"}),
            ("audience", {"aud": "another-api"}),
            ("expired", {"exp": NOW - 31}),
            ("future-iat", {"iat": NOW + 31, "nbf": NOW - 30}),
            ("excess-lifetime", {"iat": NOW - 500, "exp": NOW + 500}),
        ):
            claims = self.claims()
            claims.update(changes)
            cases.append((name, self.token(claims)))
        cases.extend([
            ("algorithm-none", self.token(header={"alg": "none"})),
            ("unknown-key", self.token(header={"kid": "unknown"})),
        ])
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cases.append(("wrong-signature", self.token(key=other)))
        for name, token in cases:
            with self.subTest(name=name):
                self.assert_code("AUTHENTICATION_FAILED", self.auth.authenticate, "Bearer " + token)

        valid = self.token()
        header, claims, signature = valid.split(".")
        tampered = json.loads(base64.urlsafe_b64decode(claims + "=" * (-len(claims) % 4)))
        tampered["sub"] = "unknown-subject"
        encoded = _b64url_encode(json.dumps(tampered, separators=(",", ":")).encode())
        self.assert_code("AUTHENTICATION_FAILED", self.auth.authenticate, f"Bearer {header}.{encoded}.{signature}")

    def test_mtls_confirmation_is_mandatory_and_exact(self):
        token, certificate_hash = self.workload_token()
        self.assert_code("MTLS_BINDING_REQUIRED", self.auth.authenticate, "Bearer " + token)
        self.assert_code("MTLS_BINDING_MISMATCH", self.auth.authenticate, "Bearer " + token, "0" * 64)
        uppercase = self.auth.authenticate("Bearer " + token, certificate_hash.upper())
        self.assertEqual("prod-workload", uppercase.actor_id)
        self.assert_code("MTLS_BINDING_REQUIRED", self.auth.authenticate, "Bearer " + token, "z" * 64)
        claims = self.claims("ci-subject", "ci-client")
        unconfirmed = self.token(claims)
        self.assert_code("MTLS_BINDING_REQUIRED", self.auth.authenticate, "Bearer " + unconfirmed, certificate_hash)

    def test_unknown_key_triggers_one_refresh_for_rotation(self):
        new_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        numbers = new_key.public_key().public_numbers()
        new_jwk = copy.deepcopy(self.jwk)
        new_jwk.update({
            "kid": "key-2",
            "n": _b64url_encode(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
            "e": _b64url_encode(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
        })

        class Loader:
            def __init__(self):
                self.current = {"keys": [self_jwk]}
                self.refreshes = 0

            def __call__(self):
                return self.current

            def refresh(self):
                self.refreshes += 1
                self.current = {"keys": [new_jwk]}
                return self.current

        self_jwk = self.jwk
        loader = Loader()
        verifier = JWTVerifier(self.settings, loader)
        token = self.token(header={"kid": "key-2"}, key=new_key)
        _, claims = verifier.verify(token, now=NOW)
        self.assertEqual("human-subject", claims["sub"])
        self.assertEqual(1, loader.refreshes)

    def test_duplicate_claim_members_and_private_jwks_are_rejected(self):
        claims = self.claims()
        pairs = [f'"{key}":{json.dumps(value)}' for key, value in claims.items()]
        pairs.insert(1, f'"iss":{json.dumps("https://attacker.invalid")}')
        encoded_header = _b64url_encode(b'{"alg":"RS256","kid":"key-1","typ":"JWT"}')
        encoded_claims = _b64url_encode(("{" + ",".join(pairs) + "}").encode())
        signing_input = f"{encoded_header}.{encoded_claims}".encode("ascii")
        signature = self.private.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        token = f"{encoded_header}.{encoded_claims}.{_b64url_encode(signature)}"
        self.assert_code("AUTHENTICATION_FAILED", self.auth.authenticate, "Bearer " + token)

        private_jwk = dict(self.jwk)
        private_jwk["d"] = "forbidden"
        verifier = JWTVerifier(self.settings, lambda: {"keys": [private_jwk]})
        self.assert_code("AUTHENTICATION_FAILED", verifier.verify, self.token(), now=NOW)


if __name__ == "__main__":
    unittest.main()
