from __future__ import annotations

import unittest

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from .tls_fixtures import make_test_certificate


class TLSCertificateFixtureTests(unittest.TestCase):
    def test_ca_server_and_client_have_matching_ski_and_aki(self):
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca = make_test_certificate(ca_key, ca_key, "Strict test CA", "Strict test CA", ca=True)
        ca_ski = ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value

        for server in (False, True):
            subject_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            certificate = make_test_certificate(
                ca_key,
                subject_key,
                ca.subject,
                "127.0.0.1" if server else "control-plane-client",
                server=server,
            )
            ski_extension = certificate.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
            aki_extension = certificate.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
            self.assertFalse(ski_extension.critical)
            self.assertFalse(aki_extension.critical)
            self.assertEqual(
                x509.SubjectKeyIdentifier.from_public_key(subject_key.public_key()).digest,
                ski_extension.value.digest,
            )
            self.assertEqual(ca_ski.digest, aki_extension.value.key_identifier)
            self.assertIsNone(aki_extension.value.authority_cert_issuer)
            self.assertIsNone(aki_extension.value.authority_cert_serial_number)

        ca_aki = ca.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
        self.assertFalse(ca_aki.critical)
        self.assertEqual(ca_ski.digest, ca_aki.value.key_identifier)
        self.assertTrue(ca.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign)
        self.assertTrue(ca.extensions.get_extension_for_class(x509.KeyUsage).value.crl_sign)


if __name__ == "__main__":
    unittest.main()
