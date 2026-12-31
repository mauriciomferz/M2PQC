from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from m2pqc.hsm import DevelopmentSoftwareHSM
from m2pqc.x509_ops import CertificateAuthority, create_crl, create_development_ca, issue_x509

from .helpers import TEST_TEMP_ROOT


class X509OperationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="m2pqc-x509-", dir=TEST_TEMP_ROOT)
        self.hsm = DevelopmentSoftwareHSM(Path(self.temporary.name) / "keys")
        self.ca_pem = create_development_ca(self.hsm, "dev-ca", "M2PQC Development Issuing CA")
        self.authority = CertificateAuthority("dev-ca", "Ed25519", self.ca_pem)
        self.now = datetime.now(timezone.utc).replace(microsecond=0)

    def tearDown(self):
        self.temporary.cleanup()

    def test_hsm_signed_certificate_parses_and_verifies(self):
        subscriber = ed25519.Ed25519PrivateKey.generate()
        spki = subscriber.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        certificate = issue_x509(
            self.authority, self.hsm, subject={"commonName": "service.example.test", "dnsNames": ["service.example.test"]},
            usage="server-authentication", subject_public_key_info=spki,
            not_before=self.now - timedelta(minutes=1), not_after=self.now + timedelta(hours=1),
            serial=x509.random_serial_number(),
        )
        ca = x509.load_pem_x509_certificate(self.ca_pem)
        ca.public_key().verify(certificate.signature, certificate.tbs_certificate_bytes)
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        self.assertEqual(["service.example.test"], san.get_values_for_type(x509.DNSName))
        self.assertFalse(certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)

    def test_hsm_signed_crl_contains_reason_and_verifies(self):
        crl = create_crl(
            self.authority, self.hsm,
            [{"serialNumber": "1234ABCD", "reason": "key-compromise", "revokedAt": self.now.isoformat().replace("+00:00", "Z")}],
            this_update=self.now, next_update=self.now + timedelta(hours=1), crl_number=1,
        )
        ca = x509.load_pem_x509_certificate(self.ca_pem)
        self.assertTrue(crl.is_signature_valid(ca.public_key()))
        self.assertEqual(1, len(crl))
        self.assertEqual(x509.ReasonFlags.key_compromise, crl[0].extensions.get_extension_for_class(x509.CRLReason).value.reason)
        self.assertEqual(0x1234ABCD, crl[0].serial_number)


if __name__ == "__main__":
    unittest.main()
