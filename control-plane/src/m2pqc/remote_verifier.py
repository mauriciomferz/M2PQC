from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import ssl
from typing import Any
from urllib.parse import urlsplit
import uuid

from .artifacts import LocalArtifactResolver, ProvenanceVerifier
from .errors import ServiceError
from .models import SigningRequest, canonical_json, utc_now
from .policy import PolicyEngine
from .oci_artifacts import production_artifact_resolver
from .verification import IndependentVerifier

MAX_VERIFIER_BODY = 1_048_576
REQUIRED_CHECKS = {"artifactDigest", "signature", "requestBinding", "provenance", "policy", "transparency"}


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def _json_object(raw: bytes) -> dict[str, Any]:
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    if not isinstance(value, dict):
        raise ValueError("JSON object required")
    return value


def _resolve(base: Path, value: Any) -> Path:
    if not isinstance(value, str) or not value:
        raise ValueError("path required")
    path = Path(value)
    return path if path.is_absolute() else base / path


def _pinned_key(base: Path, value: Any) -> bytes:
    if not isinstance(value, dict):
        raise ValueError("public key configuration")
    raw = _resolve(base, value.get("publicKeyFile")).read_bytes()
    if len(raw) > 65_536 or hashlib.sha256(raw).hexdigest() != value.get("publicKeySha256"):
        raise ValueError("public key pin mismatch")
    return raw


def _signed_policy(base: Path, policy_file: Path, value: Any) -> PolicyEngine:
    if not isinstance(value, dict):
        raise ValueError("signed policy configuration")
    required = value.get("requiredSignatures")
    signers = value.get("trustedSigners")
    if isinstance(required, bool) or not isinstance(required, int) or required < 2 or not isinstance(signers, dict):
        raise ValueError("policy signature threshold")
    keys = {key_id: _pinned_key(base, item) for key_id, item in signers.items()}
    return PolicyEngine(
        policy_file, signature_path=_resolve(base, value.get("signatureFile")),
        signer_public_keys=keys, required_signatures=required,
    )


class VerifierApplication:
    def __init__(self, config_path: Path) -> None:
        raw = config_path.read_bytes()
        if len(raw) > 262_144:
            raise ValueError("configuration too large")
        config = _json_object(raw)
        base = config_path.resolve().parent
        self.verifier_id = config.get("verifierId")
        if not isinstance(self.verifier_id, str) or not 1 <= len(self.verifier_id) <= 128:
            raise ValueError("verifier identity")
        if config.get("deploymentMode", "production") == "development":
            self.resolver = LocalArtifactResolver(_resolve(base, config.get("artifactRoot")))
        else:
            self.resolver = production_artifact_resolver(config.get("artifactResolver"), base)
        builders = config.get("trustedBuilders")
        if not isinstance(builders, dict) or not builders:
            raise ValueError("trusted builders")
        builder_keys = {key: _pinned_key(base, value) for key, value in builders.items()}
        self.provenance = ProvenanceVerifier(self.resolver, builder_keys)
        self.policy = _signed_policy(
            base, _resolve(base, config.get("policyFile")), config.get("policySecurity"),
        )
        artifact_public_key = _resolve(base, config.get("artifactPublicKeyFile")).read_bytes()
        if len(artifact_public_key) > 65_536 or hashlib.sha256(artifact_public_key).hexdigest() != config.get("artifactPublicKeySha256"):
            raise ValueError("artifact public key pin")
        self.verifier = IndependentVerifier(artifact_public_key, self.provenance, self.policy)
        self.tls = config.get("tls")
        if not isinstance(self.tls, dict):
            raise ValueError("TLS configuration")

    def verify(self, body: dict[str, Any]) -> dict[str, Any]:
        request_value = body.get("request")
        if not isinstance(request_value, dict) or set(body) != {"request", "signature"}:
            raise ServiceError(400, "INVALID_REQUEST", "Verifier request and signature are required.")
        request = SigningRequest.from_dict(request_value)
        signature = base64.b64decode(body["signature"], validate=True)
        if not 1 <= len(signature) <= 16_384:
            raise ServiceError(400, "INVALID_SIGNATURE", "Signature size is invalid.")
        self.policy.assert_unchanged(request.policy_bundle_hash)
        environment = self.policy.environment(request.input.environment)
        artifact = self.resolver.read(request.input.artifact["sourceRef"], environment["maxArtifactBytes"])
        checks = self.verifier.verify(request, artifact, signature)
        return {"verifierId": self.verifier_id, "verifiedAt": utc_now(), "checks": checks}


class VerifierHandler(BaseHTTPRequestHandler):
    server_version = "M2PQC-Independent-Verifier"
    sys_version = ""

    @property
    def app(self) -> VerifierApplication:
        return self.server.app  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:
        print(f"verifier-http {self.address_string()} protocol event")

    def log_request(self, code: Any = "-", size: Any = "-") -> None:
        print(f"verifier-http {self.address_string()} {self.command} status={code}")

    def do_GET(self) -> None:
        if self.path == "/health/live":
            self._send(200, {"status": "pass"})
        else:
            self._send(404, {"code": "ROUTE_NOT_FOUND"})

    def do_POST(self) -> None:
        request_id = f"vrf_{uuid.uuid4().hex}"
        try:
            if self.path != "/v1/verify":
                raise ServiceError(404, "ROUTE_NOT_FOUND", "Verifier route was not found.")
            if self.headers.get("Content-Type", "").split(";", 1)[0].strip() != "application/json":
                raise ServiceError(400, "JSON_CONTENT_TYPE_REQUIRED", "Content-Type must be application/json.")
            length = int(self.headers.get("Content-Length", "0"))
            if not 1 <= length <= MAX_VERIFIER_BODY:
                raise ServiceError(400 if length <= 0 else 413, "REQUEST_BODY_LIMIT", "Verifier request is empty or too large.")
            body = _json_object(self.rfile.read(length))
            self._send(200, self.app.verify(body), request_id)
        except ServiceError as exc:
            self._send(exc.status, exc.problem(request_id, "/v1/verify"), request_id)
        except (ValueError, TypeError, KeyError, UnicodeError, json.JSONDecodeError) as exc:
            error = ServiceError(400, "INVALID_REQUEST", "Verifier request is malformed.")
            self._send(400, error.problem(request_id, "/v1/verify"), request_id)
        except Exception:
            error = ServiceError(500, "INTERNAL_ERROR", "Verification could not be completed safely.")
            self._send(500, error.problem(request_id, "/v1/verify"), request_id)

    def _send(self, status: int, value: dict[str, Any], request_id: str | None = None) -> None:
        raw = canonical_json(value)
        self.send_response(status)
        self.send_header("Content-Type", "application/problem+json" if status >= 400 else "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if request_id:
            self.send_header("X-Request-Id", request_id)
        self.end_headers()
        self.wfile.write(raw)


class VerifierServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int], app: VerifierApplication, base: Path) -> None:
        self.app = app
        super().__init__(address, VerifierHandler)
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_cert_chain(
            _resolve(base, app.tls.get("certificateFile")), _resolve(base, app.tls.get("privateKeyFile")),
        )
        context.load_verify_locations(_resolve(base, app.tls.get("clientCaFile")))
        self.socket = context.wrap_socket(self.socket, server_side=True)


def create_verifier_server(host: str, port: int, config_path: Path) -> VerifierServer:
    app = VerifierApplication(config_path)
    return VerifierServer((host, port), app, config_path.resolve().parent)


class RemoteIndependentVerifier:
    """mTLS client for a verifier with no signing keys and its own artifact resolver."""

    def __init__(
        self, verifier_id: str, base_url: str, ca_file: Path,
        certificate_file: Path, private_key_file: Path,
    ) -> None:
        parsed = urlsplit(base_url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ServiceError(503, "VERIFIER_CONFIGURATION_INVALID", "Verifier URL must be an HTTPS origin.")
        if not isinstance(verifier_id, str) or not 1 <= len(verifier_id) <= 128:
            raise ServiceError(503, "VERIFIER_CONFIGURATION_INVALID", "Verifier identity is invalid.")
        self.verifier_id = verifier_id
        self.host = parsed.hostname
        self.port = parsed.port or 443
        try:
            self.context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_file))
            self.context.minimum_version = ssl.TLSVersion.TLSv1_3
            self.context.load_cert_chain(certificate_file, private_key_file)
        except Exception as exc:
            raise ServiceError(503, "VERIFIER_CONFIGURATION_INVALID", "Verifier mTLS configuration is invalid.") from exc

    def verify(self, request: SigningRequest, artifact: bytes, signature: bytes) -> dict[str, bool]:
        # Deliberately do not send the caller's artifact bytes. The remote verifier
        # independently resolves and hashes the allowlisted source in its own zone.
        request_value = request.to_dict()
        request_value.update({"requesterId": request.requester_id, "tenantId": request.tenant_id})
        body = canonical_json({"request": request_value, "signature": base64.b64encode(signature).decode("ascii")})
        connection = http.client.HTTPSConnection(self.host, self.port, timeout=10, context=self.context)
        try:
            connection.request("POST", "/v1/verify", body=body, headers={"Content-Type": "application/json", "Accept": "application/json"})
            response = connection.getresponse()
            data = response.read(MAX_VERIFIER_BODY + 1)
            if len(data) > MAX_VERIFIER_BODY:
                raise ValueError("response too large")
            value = _json_object(data)
            if response.status != 200:
                code = value.get("code", "VERIFIER_REQUEST_FAILED")
                if not isinstance(code, str) or not code.isupper() or not code.replace("_", "").isalnum():
                    code = "VERIFIER_REQUEST_FAILED"
                raise ServiceError(
                    response.status, code, "Independent verifier rejected the output.", retryable=response.status >= 500,
                )
            checks = value.get("checks")
            if value.get("verifierId") != self.verifier_id or not isinstance(checks, dict) or set(checks) != REQUIRED_CHECKS:
                raise ServiceError(503, "VERIFIER_RESPONSE_INVALID", "Independent verifier response is not bound to the configured identity.")
            if any(not isinstance(item, bool) for item in checks.values()) or not all(checks[key] for key in REQUIRED_CHECKS - {"transparency"}):
                raise ServiceError(503, "VERIFIER_RESPONSE_INVALID", "Independent verifier did not validate every required property.")
            return checks
        except ServiceError:
            raise
        except Exception as exc:
            raise ServiceError(503, "VERIFIER_UNAVAILABLE", "Independent verifier is unavailable.", retryable=True) from exc
        finally:
            connection.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Independent M2PQC public-key-only verifier service")
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9443)
    arguments = parser.parse_args()
    try:
        server = create_verifier_server(arguments.host, arguments.port, arguments.config)
    except (OSError, ValueError, TypeError, ServiceError) as exc:
        raise SystemExit("Independent verifier configuration failed closed.") from exc
    print(f"Independent verifier listening with required client mTLS on {arguments.host}:{arguments.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
