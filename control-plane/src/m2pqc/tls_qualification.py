from __future__ import annotations

import argparse
from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
from typing import Any
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .models import canonical_json


MAX_CONFIG_BYTES = 262_144
MAX_CA_BYTES = 1_048_576
MAX_RESPONSE_BYTES = 65_536
TARGET_KINDS = {"registry", "witness", "verifier"}
TARGET_FIELDS = {
    "name", "kind", "url", "caFile", "certificateFile", "privateKeyFile",
    "connectHost", "connectPort",
}


class TLSQualificationError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise TLSQualificationError("TLS_CONFIG_INVALID", f"Duplicate configuration member: {key}")
        result[key] = value
    return result


def _resolve(base: Path, value: Any, *, required: bool = True) -> Path | None:
    if value is None:
        if required:
            raise TLSQualificationError("TLS_CONFIG_INVALID", "A required file path is missing.")
        return None
    if not isinstance(value, str) or not value or "\0" in value:
        raise TLSQualificationError("TLS_CONFIG_INVALID", "File paths must be non-empty strings.")
    path = Path(value)
    return path if path.is_absolute() else base / path


def _load_config(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    if not 1 <= len(raw) <= MAX_CONFIG_BYTES:
        raise TLSQualificationError("TLS_CONFIG_INVALID", "TLS qualification configuration is empty or too large.")
    try:
        if path.suffix.lower() in {".yaml", ".yml"}:
            try:
                import yaml
            except ImportError as exc:
                raise TLSQualificationError(
                    "TLS_CONFIG_INVALID", "YAML configuration requires the release dependencies.",
                ) from exc
            value = yaml.safe_load(raw)
        else:
            value = json.loads(raw, object_pairs_hook=_unique_object)
    except TLSQualificationError:
        raise
    except Exception as exc:
        raise TLSQualificationError("TLS_CONFIG_INVALID", "TLS qualification configuration cannot be parsed.") from exc
    if not isinstance(value, dict) or value.get("schemaVersion") != 1:
        raise TLSQualificationError("TLS_CONFIG_INVALID", "The TLS qualification schemaVersion must be 1.")
    if not isinstance(value.get("environment"), str) or not 1 <= len(value["environment"]) <= 64:
        raise TLSQualificationError("TLS_CONFIG_INVALID", "A bounded environment name is required.")
    if not isinstance(value.get("targets"), list) or not value["targets"]:
        raise TLSQualificationError("TLS_CONFIG_INVALID", "At least one TLS target is required.")
    return value


def _load_ca_certificates(path: Path) -> list[x509.Certificate]:
    raw = path.read_bytes()
    if not 1 <= len(raw) <= MAX_CA_BYTES:
        raise TLSQualificationError("TLS_CA_INVALID", "The pinned CA bundle is empty or too large.")
    try:
        certificates = x509.load_pem_x509_certificates(raw)
    except ValueError as exc:
        raise TLSQualificationError("TLS_CA_INVALID", "The pinned CA bundle is not valid PEM.") from exc
    if not 1 <= len(certificates) <= 64:
        raise TLSQualificationError("TLS_CA_INVALID", "The pinned CA bundle must contain 1–64 certificates.")
    return certificates


def certificate_metadata(
    certificate: x509.Certificate,
    trusted_certificates: list[x509.Certificate],
) -> dict[str, Any]:
    """Require explicit, non-critical SKI/AKI and an exact issuing-CA match."""
    try:
        ski_extension = certificate.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
        aki_extension = certificate.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
    except x509.ExtensionNotFound as exc:
        raise TLSQualificationError(
            "TLS_KEY_IDENTIFIER_MISSING", "The peer certificate must contain both SKI and AKI extensions.",
        ) from exc
    if ski_extension.critical or aki_extension.critical:
        raise TLSQualificationError(
            "TLS_KEY_IDENTIFIER_INVALID", "Peer SKI and AKI extensions must be non-critical.",
        )
    expected_ski = x509.SubjectKeyIdentifier.from_public_key(certificate.public_key()).digest
    if ski_extension.value.digest != expected_ski:
        raise TLSQualificationError(
            "TLS_KEY_IDENTIFIER_INVALID", "The peer SKI does not match its public key.",
        )
    authority_key = aki_extension.value.key_identifier
    if not authority_key:
        raise TLSQualificationError(
            "TLS_KEY_IDENTIFIER_INVALID", "The peer AKI must contain an authority key identifier.",
        )
    issuer_match = False
    for issuer in trusted_certificates:
        if issuer.subject != certificate.issuer:
            continue
        try:
            issuer_ski = issuer.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
        except x509.ExtensionNotFound:
            continue
        if issuer_ski == authority_key:
            issuer_match = True
            break
    if not issuer_match:
        raise TLSQualificationError(
            "TLS_AUTHORITY_KEY_MISMATCH", "The peer AKI does not match the issuing CA SKI in the pinned bundle.",
        )
    return {
        "subject": certificate.subject.rfc4514_string(),
        "issuer": certificate.issuer.rfc4514_string(),
        "serialNumber": f"{certificate.serial_number:x}",
        "sha256": certificate.fingerprint(hashes.SHA256()).hex(),
        "notBefore": certificate.not_valid_before_utc.isoformat().replace("+00:00", "Z"),
        "notAfter": certificate.not_valid_after_utc.isoformat().replace("+00:00", "Z"),
        "subjectKeyIdentifier": ski_extension.value.digest.hex(),
        "authorityKeyIdentifier": authority_key.hex(),
        "authorityMatchesPinnedIssuer": True,
    }


def _normalise_target(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) - TARGET_FIELDS:
        raise TLSQualificationError("TLS_CONFIG_INVALID", "A target has an invalid shape or unknown member.")
    if not isinstance(value.get("name"), str) or not 1 <= len(value["name"]) <= 128:
        raise TLSQualificationError("TLS_CONFIG_INVALID", "Each target requires a bounded name.")
    if value.get("kind") not in TARGET_KINDS:
        raise TLSQualificationError("TLS_CONFIG_INVALID", "Target kind must be registry, witness, or verifier.")
    if not isinstance(value.get("url"), str):
        raise TLSQualificationError("TLS_CONFIG_INVALID", "Each target requires an HTTPS URL.")
    parsed = urlsplit(value["url"])
    try:
        port = parsed.port
    except ValueError as exc:
        raise TLSQualificationError("TLS_CONFIG_INVALID", "Target URL contains an invalid port.") from exc
    if (
        parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
        or parsed.path not in ("", "/") or parsed.query or parsed.fragment
    ):
        raise TLSQualificationError("TLS_CONFIG_INVALID", "Target URLs must be credential-free HTTPS origins.")
    if parsed.hostname.endswith(".invalid") or "REPLACE" in value["url"]:
        raise TLSQualificationError("TLS_CONFIGURATION_REQUIRED", "Replace the placeholder target before qualification.")
    connect_host = value.get("connectHost", parsed.hostname)
    connect_port = value.get("connectPort", port or 443)
    if (
        not isinstance(connect_host, str) or not 1 <= len(connect_host) <= 253
        or any(character.isspace() for character in connect_host)
        or not isinstance(connect_port, int) or isinstance(connect_port, bool)
        or not 1 <= connect_port <= 65_535
    ):
        raise TLSQualificationError("TLS_CONFIG_INVALID", "Target connection address is invalid.")
    return {**value, "parsed": parsed, "connectHostValue": connect_host, "connectPortValue": connect_port}


def _http_probe(connection: ssl.SSLSocket, target: dict[str, Any]) -> int:
    parsed = target["parsed"]
    path = "/v2/" if target["kind"] == "registry" else "/health/live"
    request = (
        f"GET {path} HTTP/1.1\r\nHost: {parsed.netloc}\r\nAccept: application/json\r\n"
        "Connection: close\r\nUser-Agent: M2PQC-TLS-Qualification/1\r\n\r\n"
    )
    connection.sendall(request.encode("ascii"))
    response = http.client.HTTPResponse(connection)
    response.begin()
    body = response.read(MAX_RESPONSE_BYTES + 1)
    if len(body) > MAX_RESPONSE_BYTES:
        raise TLSQualificationError("TLS_HEALTH_INVALID", "The health response exceeded the size limit.")
    if target["kind"] == "registry":
        if response.status not in {200, 401, 403}:
            raise TLSQualificationError(
                "TLS_HEALTH_INVALID", "The registry /v2/ endpoint did not return an expected reachability status.",
            )
    else:
        if response.status != 200:
            raise TLSQualificationError(
                "TLS_HEALTH_INVALID", "The mTLS health endpoint did not return HTTP 200.",
            )
        try:
            value = json.loads(body, object_pairs_hook=_unique_object)
        except Exception as exc:
            raise TLSQualificationError("TLS_HEALTH_INVALID", "The health response is not valid JSON.") from exc
        if not isinstance(value, dict) or value.get("status") != "pass":
            raise TLSQualificationError("TLS_HEALTH_INVALID", "The health endpoint did not report status=pass.")
    return response.status


def validate_target(value: Any, *, base: Path, timeout: float = 10.0) -> dict[str, Any]:
    target = _normalise_target(value)
    ca_file = _resolve(base, target.get("caFile"))
    certificate_file = _resolve(base, target.get("certificateFile"), required=False)
    private_key_file = _resolve(base, target.get("privateKeyFile"), required=False)
    if target["kind"] in {"witness", "verifier"} and not (certificate_file and private_key_file):
        raise TLSQualificationError("TLS_CONFIG_INVALID", "Witness and verifier targets require mTLS credentials.")
    if bool(certificate_file) != bool(private_key_file):
        raise TLSQualificationError("TLS_CONFIG_INVALID", "Client certificate and private key must be configured together.")
    trusted_certificates = _load_ca_certificates(ca_file)
    try:
        context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_file))
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = True
        context.verify_flags |= ssl.VERIFY_X509_STRICT
        if certificate_file and private_key_file:
            context.load_cert_chain(str(certificate_file), str(private_key_file))
    except (OSError, ValueError, ssl.SSLError) as exc:
        raise TLSQualificationError("TLS_CONFIG_INVALID", "The target TLS context could not be initialized.") from exc

    parsed = target["parsed"]
    try:
        with socket.create_connection(
            (target["connectHostValue"], target["connectPortValue"]), timeout=timeout,
        ) as raw_connection:
            raw_connection.settimeout(timeout)
            with context.wrap_socket(raw_connection, server_hostname=parsed.hostname) as connection:
                peer = connection.getpeercert(binary_form=True)
                if not peer:
                    raise TLSQualificationError("TLS_PEER_CERTIFICATE_MISSING", "The server sent no certificate.")
                certificate = x509.load_der_x509_certificate(peer)
                metadata = certificate_metadata(certificate, trusted_certificates)
                tls_version = connection.version()
                cipher = connection.cipher()
                http_status = _http_probe(connection, target)
    except TLSQualificationError:
        raise
    except (OSError, ValueError, ssl.SSLError, http.client.HTTPException) as exc:
        raise TLSQualificationError(
            "TLS_VALIDATION_FAILED", f"Strict TLS validation or safe HTTP probing failed: {type(exc).__name__}: {exc}",
        ) from exc
    return {
        "name": target["name"],
        "kind": target["kind"],
        "url": target["url"],
        "result": "PASS",
        "tlsVersion": tls_version,
        "cipher": cipher[0] if cipher else None,
        "httpStatus": http_status,
        "peerCertificate": metadata,
    }


def qualify(path: Path, *, timeout: float = 10.0) -> dict[str, Any]:
    config = _load_config(path)
    targets = config["targets"]
    names = [item.get("name") if isinstance(item, dict) else None for item in targets]
    if any(not isinstance(name, str) for name in names) or len(names) != len(set(names)):
        raise TLSQualificationError("TLS_CONFIG_INVALID", "Target names must be unique strings.")
    kinds = [
        item.get("kind") if isinstance(item, dict) and isinstance(item.get("kind"), str) else None
        for item in targets
    ]
    missing = sorted(TARGET_KINDS - set(kinds))
    if missing:
        raise TLSQualificationError(
            "TLS_CONFIG_INVALID", f"Configuration must include registry, witness, and verifier targets; missing: {', '.join(missing)}",
        )
    results = []
    for target in targets:
        try:
            results.append(validate_target(target, base=path.resolve().parent, timeout=timeout))
        except TLSQualificationError as exc:
            results.append({
                "name": target.get("name") if isinstance(target, dict) else None,
                "kind": target.get("kind") if isinstance(target, dict) else None,
                "url": target.get("url") if isinstance(target, dict) else None,
                "result": "FAIL",
                "code": exc.code,
                "detail": str(exc),
            })
        except (OSError, ValueError) as exc:
            results.append({
                "name": target.get("name") if isinstance(target, dict) else None,
                "kind": target.get("kind") if isinstance(target, dict) else None,
                "url": target.get("url") if isinstance(target, dict) else None,
                "result": "FAIL",
                "code": "TLS_CONFIGURATION_UNAVAILABLE",
                "detail": f"Required TLS configuration could not be read: {type(exc).__name__}: {exc}",
            })
    return {
        "schemaVersion": "1.0",
        "generatedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "environment": config["environment"],
        "result": "PASS" if all(item["result"] == "PASS" for item in results) else "FAIL",
        "scope": "Strict TLS 1.3 chain, hostname, peer SKI/AKI, mTLS where required, and safe HTTP reachability checks.",
        "targets": results,
        "productionApproval": False,
        "limitations": [
            "This gate does not prove artifact authorization, signature verification, revocation freshness, HA, or production readiness.",
            "Registry status 401 or 403 proves TLS and registry reachability only; content authorization requires a separate pinned-digest test.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate staging registry, witness, and verifier TLS chains without disabling verification.")
    parser.add_argument("--config", type=Path, required=True, help="JSON or YAML TLS target configuration")
    parser.add_argument("--output", type=Path, help="Optional secret-free JSON evidence output")
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-connection timeout in seconds (maximum 30)")
    arguments = parser.parse_args()
    if not 0.5 <= arguments.timeout <= 30:
        raise SystemExit("Timeout must be between 0.5 and 30 seconds.")
    try:
        report = qualify(arguments.config, timeout=arguments.timeout)
    except (OSError, TLSQualificationError, ValueError) as exc:
        code = exc.code if isinstance(exc, TLSQualificationError) else "TLS_CONFIGURATION_UNAVAILABLE"
        print(canonical_json({"result": "FAIL", "code": code, "detail": str(exc)}).decode("utf-8"))
        raise SystemExit(2) from exc
    raw = canonical_json(report)
    if arguments.output:
        descriptor = os.open(arguments.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "wb") as output:
            output.write(raw)
            output.write(b"\n")
    print(raw.decode("utf-8"))
    if report["result"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
