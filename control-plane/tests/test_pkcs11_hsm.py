from __future__ import annotations

import hashlib
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, utils

from m2pqc.errors import ServiceError
from m2pqc.pkcs11_hsm import PKCS11HSM

from .helpers import TEST_TEMP_ROOT


class FakeMechanism:
    def __init__(self, value):
        self.value = value


class FakeToken:
    serialNumber = "token-serial-1"
    label = "m2pqc-test-token"


class FakeSession:
    def __init__(self, lib):
        self.lib = lib
        self.logged_in = False

    def login(self, pin, user_type):
        if self.lib.login_error:
            raise RuntimeError("login failed")
        self.logged_in = True
        self.lib.logins.append((pin, user_type))

    def logout(self):
        if self.lib.close_error:
            raise RuntimeError("logout failed")

    def closeSession(self):
        if self.lib.close_error:
            raise RuntimeError("close failed")

    def findObjects(self, template):
        label = next(value for attribute, value in template if attribute == FakeModule.CKA_LABEL)
        if label != self.lib.label or self.lib.object_missing:
            return []
        return [self.lib.handle]

    def getAttributeValue(self, handle, attributes):
        return list(self.lib.attributes)

    def sign(self, handle, payload, mechanism):
        if self.lib.sign_error:
            raise RuntimeError("transport lost during sign")
        self.lib.sign_calls.append((handle, payload, mechanism.value))
        return self.lib.signature


class FakeLib:
    def __init__(self):
        self.loaded = None
        self.label = "artifact-key"
        self.handle = object()
        self.attributes = [False, True, True, True]
        self.signature = b"test-signature"
        self.sign_calls = []
        self.logins = []
        self.sign_error = False
        self.login_error = False
        self.close_error = False
        self.object_missing = False
        self.session = FakeSession(self)

    def load(self, path):
        self.loaded = path

    def getSlotList(self, token_present=False):
        return [7]

    def getTokenInfo(self, slot):
        return FakeToken()

    def openSession(self, slot, flags):
        self.session = FakeSession(self)
        return self.session


class FakeModule:
    CKF_SERIAL_SESSION = 1
    CKU_USER = 2
    CKA_CLASS = 3
    CKO_PRIVATE_KEY = 4
    CKA_LABEL = 5
    CKA_SIGN = 6
    CKA_EXTRACTABLE = 7
    CKA_SENSITIVE = 8
    CKA_NEVER_EXTRACTABLE = 9
    CKM_SHA256_RSA_PKCS = 100
    Mechanism = FakeMechanism

    def __init__(self):
        self.lib = FakeLib()

    def PyKCS11Lib(self):
        return self.lib


class PKCS11HSMTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="m2pqc-hsm-test-", dir=TEST_TEMP_ROOT)
        self.root = Path(self.temporary.name)
        self.pin = self.root / "hsm-pin"
        self.pin.write_text("test-only-pin\n", encoding="utf-8")
        public = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
        self.public_pem = public.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self.public_path = self.root / "artifact-public.pem"
        self.public_path.write_bytes(self.public_pem)
        self.module = FakeModule()

    def tearDown(self):
        self.temporary.cleanup()

    def config(self):
        return {
            "libraryPath": "/test/pkcs11.so", "slotId": 7,
            "tokenSerial": "token-serial-1", "tokenLabel": "m2pqc-test-token",
            "pinFile": str(self.pin),
            "keys": {
                "artifact": {
                    "label": "artifact-key", "publicKeyFile": str(self.public_path),
                    "publicKeySha256": hashlib.sha256(self.public_pem).hexdigest(),
                    "mechanisms": {"RSA-SHA256": {"mechanism": "CKM_SHA256_RSA_PKCS"}},
                }
            },
        }

    def assert_code(self, code, callable_, *args):
        with self.assertRaises(ServiceError) as caught:
            callable_(*args)
        self.assertEqual(code, caught.exception.code)
        return caught.exception

    def test_allowed_sign_uses_pinned_key_and_nonexportable_object(self):
        hsm = PKCS11HSM(self.config(), module=self.module)
        signature = hsm.sign("artifact", b"domain-separated-message", "RSA-SHA256")
        self.assertEqual(b"test-signature", signature)
        self.assertEqual(self.public_pem, hsm.public_key("artifact"))
        self.assertEqual([(self.module.lib.handle, b"domain-separated-message", 100)], self.module.lib.sign_calls)
        self.assertEqual([("test-only-pin", FakeModule.CKU_USER)], self.module.lib.logins)
        self.assertTrue(hsm.ready())
        self.assertFalse(hasattr(hsm, "export_key"))

    def test_key_and_mechanism_allowlists_fail_before_session_use(self):
        hsm = PKCS11HSM(self.config(), module=self.module)
        self.assert_code("KEY_DENIED", hsm.sign, "other-key", b"message", "RSA-SHA256")
        self.assert_code("MECHANISM_DENIED", hsm.sign, "artifact", b"message", "other-mechanism")
        self.assertEqual([], self.module.lib.sign_calls)
        self.assert_code("KEY_NOT_FOUND", hsm.public_key, "other-key")

    def test_extractable_or_exported_object_is_denied_before_sign(self):
        hsm = PKCS11HSM(self.config(), module=self.module)
        for attributes in ([True, True, False, True], [False, False, True, True], [False, True, False, True]):
            with self.subTest(attributes=attributes):
                self.module.lib.attributes = attributes
                self.assert_code("HSM_KEY_CUSTODY_INVALID", hsm.sign, "artifact", b"message", "RSA-SHA256")
        self.assertEqual([], self.module.lib.sign_calls)

    def test_sign_transport_failure_requires_nonretryable_reconciliation(self):
        hsm = PKCS11HSM(self.config(), module=self.module)
        self.module.lib.sign_error = True
        error = self.assert_code(
            "SIGNING_RECONCILIATION_REQUIRED", hsm.sign, "artifact", b"message", "RSA-SHA256",
        )
        self.assertFalse(error.retryable)
        self.assertNotIn("test-only-pin", str(error))

    def test_pre_sign_failures_and_cleanup_do_not_create_false_uncertainty(self):
        hsm = PKCS11HSM(self.config(), module=self.module)
        self.module.lib.object_missing = True
        error = self.assert_code("HSM_KEY_UNAVAILABLE", hsm.sign, "artifact", b"message", "RSA-SHA256")
        self.assertTrue(error.retryable)
        self.module.lib.object_missing = False
        self.module.lib.close_error = True
        self.assertEqual(b"test-signature", hsm.sign("artifact", b"message", "RSA-SHA256"))
        self.module.lib.login_error = True
        self.assertFalse(hsm.ready())

    def test_public_key_pin_and_token_identity_are_enforced(self):
        config = self.config()
        config["keys"]["artifact"]["publicKeySha256"] = "0" * 64
        self.assert_code("HSM_PUBLIC_KEY_INVALID", lambda: PKCS11HSM(config, module=self.module))
        config = self.config()
        config["tokenSerial"] = "wrong-token"
        hsm = PKCS11HSM(config, module=self.module)
        self.assertFalse(hsm.ready())
        self.assert_code("HSM_UNAVAILABLE", hsm.sign, "artifact", b"message", "RSA-SHA256")

    def test_reviewed_numeric_mechanism_and_raw_ecdsa_conversion(self):
        private = ec.generate_private_key(ec.SECP256R1())
        pem = private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self.public_path.write_bytes(pem)
        config = self.config()
        config["keys"]["artifact"].update({
            "publicKeySha256": hashlib.sha256(pem).hexdigest(),
            "mechanisms": {
                "VENDOR-ECDSA": {
                    "mechanism": 9999, "input": "sha256",
                    "signatureEncoding": "ecdsa-der", "rawScalarBytes": 32,
                }
            },
        })
        self.module.lib.signature = (1).to_bytes(32, "big") + (2).to_bytes(32, "big")
        hsm = PKCS11HSM(config, module=self.module)
        signature = hsm.sign("artifact", b"message", "VENDOR-ECDSA")
        self.assertEqual((1, 2), utils.decode_dss_signature(signature))
        self.assertEqual(hashlib.sha256(b"message").digest(), self.module.lib.sign_calls[0][1])
        self.assertEqual(9999, self.module.lib.sign_calls[0][2])


if __name__ == "__main__":
    unittest.main()
