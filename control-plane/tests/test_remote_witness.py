from __future__ import annotations

import http.client
from pathlib import Path
import ssl
import threading
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from m2pqc.audit import AuditPublisher
from m2pqc.errors import ServiceError
from m2pqc.remote_witness import RemoteWitness, WitnessTLSConfig, create_witness_server
from m2pqc.transparency import MerkleTransparencyLog
from m2pqc.witness import DevelopmentWitness, verify_witness_record

from .helpers import Harness
from .tls_fixtures import make_test_certificate


class RemoteWitnessTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ca_cert = make_test_certificate(
            self.ca_key, self.ca_key, "M2PQC Test CA", "M2PQC Test CA", ca=True,
        )
        self.ca_path = self._write_cert("ca.pem", self.ca_cert)
        server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        client_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        server_cert = make_test_certificate(self.ca_key, server_key, "M2PQC Test CA", "127.0.0.1", server=True)
        client_cert = make_test_certificate(self.ca_key, client_key, "M2PQC Test CA", "control-plane-client")
        self.server_cert = self._write_cert("server.pem", server_cert)
        self.server_key = self._write_key("server-key.pem", server_key)
        self.client_cert = self._write_cert("client.pem", client_cert)
        self.client_key = self._write_key("client-key.pem", client_key)
        self.log = MerkleTransparencyLog(self.h.root / "remote-log.db", "remote-log")
        self.signer = lambda payload: self.h.hsm.sign("dev-transparency", payload, "Ed25519")
        self.backend = DevelopmentWitness(
            "remote-witness", self.h.root / "remote-witness-state.json", self.h.hsm.public_key("dev-transparency"),
        )
        self.public_path = self.h.root / "remote-witness-public.pem"
        self.public_path.write_bytes(self.backend.public_key())
        self.server = create_witness_server(
            "127.0.0.1", 0, self.backend,
            WitnessTLSConfig(self.server_cert, self.server_key, self.ca_path),
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.remote = RemoteWitness(
            "remote-witness", f"https://127.0.0.1:{self.server.server_address[1]}", self.public_path,
            self.ca_path, self.client_cert, self.client_key,
        )
        self.remote.context.verify_flags |= ssl.VERIFY_X509_STRICT

    def tearDown(self):
        self.server.shutdown()
        self.thread.join(timeout=5)
        self.server.server_close()
        self.h.close()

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

    def test_remote_growth_and_idempotent_replay(self):
        first = self.log.append({"event": "one"}, self.signer)["checkpoint"]
        first_record = self.remote.witness(self.log, first["id"])
        self.assertTrue(verify_witness_record(first_record, first, self.remote.public_key()))
        second = self.log.append({"event": "two"}, self.signer)["checkpoint"]
        second_record = self.remote.witness(self.log, second["id"])
        self.assertTrue(verify_witness_record(second_record, second, self.remote.public_key()))
        replay = self.remote.witness(self.log, second["id"])
        self.assertEqual(second_record, replay)
        self.assertEqual(2, self.backend.state_view()["checkpoint"]["treeSize"])

    def test_audit_publisher_uses_remote_quorum_without_duplicate_leaves(self):
        publisher = AuditPublisher(self.h.repository, self.log, self.signer, [self.remote])
        self.h.service.audit = None
        self.h.create()
        published = publisher.publish_all()
        self.assertEqual(1, len(published))
        self.assertEqual(1, published[0]["checkpoint"]["treeSize"])
        self.assertTrue(verify_witness_record(
            published[0]["checkpoint"]["witnesses"][0], published[0]["checkpoint"], self.remote.public_key(),
        ))
        self.h.create()
        publisher.publish_all()
        self.assertEqual(2, self.log.latest_checkpoint()["treeSize"])
        publisher.publish_all()
        self.assertEqual(2, self.log.latest_checkpoint()["treeSize"])

    def test_remote_same_size_fork_is_preserved_as_conflict(self):
        self.log.append({"event": "original"}, self.signer)
        original = self.log.latest_checkpoint()
        self.remote.witness(self.log, original["id"])
        fork_log = MerkleTransparencyLog(self.h.root / "remote-fork.db", "remote-log")
        fork_log.append({"event": "fork"}, self.signer)
        fork = fork_log.latest_checkpoint()
        with self.assertRaises(ServiceError) as caught:
            self.remote.witness(fork_log, fork["id"])
        self.assertEqual("TRANSPARENCY_FORK_DETECTED", caught.exception.code)
        self.assertEqual(original["rootHash"], self.backend.state_view()["checkpoint"]["rootHash"])

    def test_mtls_client_certificate_is_required(self):
        context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(self.ca_path))
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        connection = http.client.HTTPSConnection(
            "127.0.0.1", self.server.server_address[1], timeout=5, context=context,
        )
        try:
            with self.assertRaises((ssl.SSLError, http.client.HTTPException, ConnectionError, OSError)):
                connection.request("GET", "/v1/witness/state")
                response = connection.getresponse()
                if response.status == 200:
                    raise AssertionError("unauthenticated client received witness state")
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
