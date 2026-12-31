from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import ssl
from typing import Any
from urllib.parse import urlsplit
import uuid

from cryptography.hazmat.primitives import serialization

from .errors import ServiceError
from .transparency import MerkleTransparencyLog
from .witness import DevelopmentWitness

MAX_WITNESS_BODY = 1_048_576
ERROR_CODE = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


@dataclass(frozen=True)
class WitnessTLSConfig:
    certificate_file: Path
    private_key_file: Path
    client_ca_file: Path


class WitnessApplication:
    def __init__(self, witness: DevelopmentWitness) -> None:
        self.witness = witness


class WitnessHandler(BaseHTTPRequestHandler):
    server_version = "M2PQC-Witness"
    sys_version = ""

    @property
    def app(self) -> WitnessApplication:
        return self.server.app  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:
        print(f"witness-http {self.address_string()} {format % args}")

    def do_GET(self) -> None:
        if self.path == "/v1/witness/state":
            self._send(200, self.app.witness.state_view())
        elif self.path == "/health/live":
            self._send(200, {"status": "pass"})
        else:
            self._error(ServiceError(404, "ROUTE_NOT_FOUND", "Witness route was not found."))

    def do_POST(self) -> None:
        request_id = f"wtn_{uuid.uuid4().hex}"
        try:
            if self.path != "/v1/witness/countersign":
                raise ServiceError(404, "ROUTE_NOT_FOUND", "Witness route was not found.")
            if self.headers.get("Content-Type", "").split(";", 1)[0].strip() != "application/json":
                raise ServiceError(400, "JSON_CONTENT_TYPE_REQUIRED", "Content-Type must be application/json.")
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError as exc:
                raise ServiceError(400, "INVALID_CONTENT_LENGTH", "Content-Length is invalid.") from exc
            if length <= 0 or length > MAX_WITNESS_BODY:
                raise ServiceError(400 if length <= 0 else 413, "REQUEST_BODY_LIMIT", "Witness request is empty or too large.")
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"), object_pairs_hook=_unique_object)
                if not isinstance(body, dict) or not isinstance(body.get("checkpoint"), dict):
                    raise ValueError("checkpoint required")
                proof = body.get("consistencyProof")
                if proof is not None and not isinstance(proof, dict):
                    raise ValueError("proof object required")
            except (ValueError, UnicodeError, json.JSONDecodeError) as exc:
                raise ServiceError(400, "INVALID_JSON", "Witness request must be a bounded JSON object.") from exc
            record = self.app.witness.countersign(body["checkpoint"], proof)
            self._send(200, record, request_id)
        except ServiceError as exc:
            self._error(exc, request_id)
        except Exception:
            self._error(ServiceError(500, "INTERNAL_ERROR", "Witness request could not be completed safely."), request_id)

    def _error(self, error: ServiceError, request_id: str | None = None) -> None:
        request_id = request_id or f"wtn_{uuid.uuid4().hex}"
        self._send(error.status, error.problem(request_id, self.path), request_id)

    def _send(self, status: int, value: dict[str, Any], request_id: str | None = None) -> None:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/problem+json" if status >= 400 else "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if request_id:
            self.send_header("X-Request-Id", request_id)
        self.end_headers()
        self.wfile.write(raw)


class WitnessServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int], app: WitnessApplication, tls: WitnessTLSConfig) -> None:
        self.app = app
        super().__init__(address, WitnessHandler)
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_cert_chain(tls.certificate_file, tls.private_key_file)
        context.load_verify_locations(tls.client_ca_file)
        self.socket = context.wrap_socket(self.socket, server_side=True)


def create_witness_server(
    host: str, port: int, witness: DevelopmentWitness, tls: WitnessTLSConfig,
) -> WitnessServer:
    return WitnessServer((host, port), WitnessApplication(witness), tls)


class RemoteWitness:
    """mTLS client for a separately deployed witness; no witness private key is shared."""

    def __init__(
        self, witness_id: str, base_url: str, public_key_file: Path,
        ca_file: Path, certificate_file: Path, private_key_file: Path,
    ) -> None:
        parsed = urlsplit(base_url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ServiceError(503, "WITNESS_CONFIGURATION_INVALID", "Remote witness URL must be an HTTPS origin.")
        self.witness_id = witness_id
        self.base_url = base_url.rstrip("/")
        self.host = parsed.hostname
        self.port = parsed.port or 443
        try:
            self._public_key = public_key_file.read_bytes()
            if len(self._public_key) > 65_536:
                raise ValueError("public key too large")
            serialization.load_pem_public_key(self._public_key)
        except (OSError, ValueError) as exc:
            raise ServiceError(503, "WITNESS_CONFIGURATION_INVALID", "Remote witness public key is invalid.") from exc
        self.context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_file))
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(certificate_file, private_key_file)

    def public_key(self) -> bytes:
        return self._public_key

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        raw = None if body is None else json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        headers = {"Accept": "application/json"}
        if raw is not None:
            headers["Content-Type"] = "application/json"
        connection = http.client.HTTPSConnection(
            self.host, self.port, timeout=5, context=self.context,
        )
        try:
            connection.request(method, path, body=raw, headers=headers)
            response = connection.getresponse()
            length = response.getheader("Content-Length")
            if length is not None and int(length) > MAX_WITNESS_BODY:
                raise ValueError("response too large")
            data = response.read(MAX_WITNESS_BODY + 1)
            if len(data) > MAX_WITNESS_BODY:
                raise ValueError("response too large")
            value = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object)
            if not isinstance(value, dict):
                raise ValueError("response object required")
            if response.status >= 400:
                code = value.get("code", "WITNESS_REQUEST_FAILED")
                if not isinstance(code, str) or not ERROR_CODE.fullmatch(code):
                    code = "WITNESS_REQUEST_FAILED"
                raise ServiceError(response.status, code, "Remote witness rejected the checkpoint.", retryable=response.status >= 500)
            return value
        except ServiceError:
            raise
        except Exception as exc:
            raise ServiceError(503, "WITNESS_UNAVAILABLE", "Remote witness is unavailable.", retryable=True) from exc
        finally:
            connection.close()

    def witness(self, log: MerkleTransparencyLog, checkpoint_id: str) -> dict[str, Any]:
        checkpoint = log.checkpoint(checkpoint_id)
        state = self._request("GET", "/v1/witness/state")
        proof = None
        if state:
            previous = state.get("checkpoint", {})
            if previous.get("logId") == checkpoint["logId"] and previous.get("treeSize", 0) <= checkpoint["treeSize"]:
                proof = log.consistency_proof(previous["treeSize"], checkpoint["treeSize"])
        record = self._request("POST", "/v1/witness/countersign", {
            "checkpoint": checkpoint, "consistencyProof": proof,
        })
        if record.get("witnessId") != self.witness_id:
            raise ServiceError(503, "WITNESS_SIGNATURE_INVALID", "Remote witness returned the wrong identity.")
        return record


def main() -> None:
    parser = argparse.ArgumentParser(description="Independently deployable M2PQC witness service")
    parser.add_argument("--witness-id", required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--log-public-key", type=Path, required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--tls-certificate", type=Path, required=True)
    parser.add_argument("--tls-private-key", type=Path, required=True)
    parser.add_argument("--client-ca", type=Path, required=True)
    arguments = parser.parse_args()
    try:
        log_public_key = arguments.log_public_key.read_bytes()
        if len(log_public_key) > 65_536:
            raise ValueError("log public key too large")
    except (OSError, ValueError) as exc:
        raise SystemExit("Log public key could not be read.") from exc
    witness = DevelopmentWitness(arguments.witness_id, arguments.state, log_public_key)
    tls = WitnessTLSConfig(arguments.tls_certificate, arguments.tls_private_key, arguments.client_ca)
    server = create_witness_server(arguments.host, arguments.port, witness, tls)
    print("WARNING: development witness software key; production key custody requires qualification.")
    print(f"Witness listening with required client mTLS on {arguments.host}:{arguments.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
