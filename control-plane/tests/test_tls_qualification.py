from __future__ import annotations

from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
import json
from pathlib import Path
import ssl
import tempfile
import threading
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from m2pqc.tls_qualification import TLSQualificationError, qualify, validate_target

from .helpers import TEST_TEMP_ROOT
from .tls_fixtures import make_test_certificate


class _ProbeHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/v2/":
            status, body = 401, b'{"errors":[{"code":"UNAUTHORIZED"}]}'
        elif self.path == "/health/live":
            status, body = 200, b'{"status":"pass"}'
        else:
            status, body = 404, b'{"code":"ROUTE_NOT_FOUND"}'
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


class StagingTLSQualificationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="m2pqc-tls-gate-", dir=TEST_TEMP_ROOT)
        self.root = Path(self.temporary.name)
        self.servers = []
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        client_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca = make_test_certificate(ca_key, ca_key, "Staging gate CA", "Staging gate CA", ca=True)
        server = make_test_certificate(ca_key, server_key, ca.subject, "127.0.0.1", server=True)
        client = make_test_certificate(ca_key, client_key, ca.subject, "staging-qualifier")
        self._write_cert("ca.pem", ca)
        self._write_cert("server.pem", server)
        self._write_cert("client.pem", client)
        self._write_key("server-key.pem", server_key)
        self._write_key("client-key.pem", client_key)

        registry = self._start_server()
        witness = self._start_server(mtls=True)
        verifier = self._start_server(mtls=True)
        self.config = self.root / "staging-tls.json"
        self.config.write_text(json.dumps({
            "schemaVersion": 1,
            "environment": "staging-fixture",
            "targets": [
                {
                    "name": "registry", "kind": "registry",
                    "url": f"https://127.0.0.1:{registry.server_address[1]}", "caFile": "ca.pem",
                },
                {
                    "name": "witness", "kind": "witness",
                    "url": f"https://127.0.0.1:{witness.server_address[1]}", "caFile": "ca.pem",
                    "certificateFile": "client.pem", "privateKeyFile": "client-key.pem",
                },
                {
                    "name": "verifier", "kind": "verifier",
                    "url": f"https://127.0.0.1:{verifier.server_address[1]}", "caFile": "ca.pem",
                    "certificateFile": "client.pem", "privateKeyFile": "client-key.pem",
                },
            ],
        }), encoding="utf-8")

    def tearDown(self):
        for server, thread in reversed(self.servers):
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()
        self.temporary.cleanup()

    def _write_cert(self, name, certificate):
        path = self.root / name
        path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))

    def _write_key(self, name, key):
        path = self.root / name
        path.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
        ))

    def _start_server(self, *, mtls=False, certificate="server.pem", key="server-key.pem", ca="ca.pem"):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _ProbeHandler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        if mtls:
            context.verify_mode = ssl.CERT_REQUIRED
            context.load_verify_locations(self.root / ca)
        context.load_cert_chain(self.root / certificate, self.root / key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.servers.append((server, thread))
        return server

    def test_complete_staging_gate_passes_with_strict_chains_and_mtls(self):
        report = qualify(self.config)
        self.assertEqual("PASS", report["result"])
        self.assertFalse(report["productionApproval"])
        self.assertEqual(["registry", "witness", "verifier"], [item["kind"] for item in report["targets"]])
        self.assertEqual([401, 200, 200], [item["httpStatus"] for item in report["targets"]])
        for target in report["targets"]:
            self.assertEqual("TLSv1.3", target["tlsVersion"])
            self.assertTrue(target["peerCertificate"]["authorityMatchesPinnedIssuer"])
            self.assertEqual(64, len(target["peerCertificate"]["sha256"]))
        serialized = json.dumps(report)
        self.assertNotIn("PRIVATE KEY", serialized)
        self.assertNotIn("client-key.pem", serialized)

    def test_missing_aki_and_placeholder_endpoints_fail_closed(self):
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca = make_test_certificate(ca_key, ca_key, "Missing AKI CA", "Missing AKI CA", ca=True)
        self._write_cert("bad-ca.pem", ca)
        now = datetime.now(timezone.utc)
        bad_server = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")]))
            .issuer_name(ca.subject)
            .public_key(server_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=2))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        self._write_cert("bad-server.pem", bad_server)
        self._write_key("bad-server-key.pem", server_key)
        server = self._start_server(certificate="bad-server.pem", key="bad-server-key.pem", ca="bad-ca.pem")
        with self.assertRaises(TLSQualificationError) as caught:
            validate_target({
                "name": "bad-registry", "kind": "registry",
                "url": f"https://127.0.0.1:{server.server_address[1]}", "caFile": "bad-ca.pem",
            }, base=self.root)
        self.assertEqual("TLS_VALIDATION_FAILED", caught.exception.code)
        self.assertIn("certificate verify failed", str(caught.exception))

        with self.assertRaises(TLSQualificationError) as placeholder:
            validate_target({
                "name": "placeholder", "kind": "registry",
                "url": "https://registry.example.invalid", "caFile": "ca.pem",
            }, base=self.root)
        self.assertEqual("TLS_CONFIGURATION_REQUIRED", placeholder.exception.code)


if __name__ == "__main__":
    unittest.main()
