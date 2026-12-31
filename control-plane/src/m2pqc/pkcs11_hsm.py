from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import threading
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import utils

from .errors import ServiceError
from .hsm import HSM

NAMED_MECHANISMS = {
    "CKM_EDDSA": "CKM_EDDSA",
    "CKM_SHA256_RSA_PKCS": "CKM_SHA256_RSA_PKCS",
    "CKM_ECDSA": "CKM_ECDSA",
    "CKM_ECDSA_SHA256": "CKM_ECDSA_SHA256",
}


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


@dataclass(frozen=True)
class MechanismProfile:
    value: Any
    input_mode: str = "message"
    signature_encoding: str = "raw"
    raw_scalar_bytes: int | None = None


@dataclass(frozen=True)
class KeyProfile:
    label: str
    public_key_pem: bytes
    mechanisms: dict[str, MechanismProfile]


class PKCS11HSM(HSM):
    """Configurable PKCS#11 signing boundary with no key-export operation.

    Vendor/PQC mechanism numbers are accepted only as explicit reviewed integers.
    This adapter's tests do not qualify any physical HSM, mechanism, or PQC profile.
    """

    def __init__(self, config: dict[str, Any], *, module: Any | None = None) -> None:
        self._lock = threading.Lock()
        self.module = module or self._import_driver()
        self.config = config
        self.library_path = self._string(config, "libraryPath", 4096)
        self.slot_id = self._integer(config, "slotId", minimum=0)
        self.expected_token_serial = config.get("tokenSerial")
        self.expected_token_label = config.get("tokenLabel")
        self.pin = self._read_pin(config.get("pinFile"))
        self.keys = self._parse_keys(config.get("keys"))
        self.lib = self.module.PyKCS11Lib()
        try:
            self.lib.load(self.library_path)
        except Exception as exc:
            raise ServiceError(503, "HSM_DRIVER_UNAVAILABLE", "The configured PKCS#11 library could not be loaded.") from exc

    @classmethod
    def from_config(cls, path: Path) -> "PKCS11HSM":
        try:
            raw = path.read_bytes()
            if len(raw) > 262_144:
                raise ValueError("configuration too large")
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
            if not isinstance(value, dict):
                raise ValueError("configuration object required")
            return cls(value)
        except ServiceError:
            raise
        except (OSError, ValueError, TypeError, UnicodeError, json.JSONDecodeError) as exc:
            raise ServiceError(503, "HSM_CONFIGURATION_INVALID", "PKCS#11 configuration is invalid.") from exc

    @staticmethod
    def _import_driver():
        try:
            import PyKCS11
        except ImportError as exc:
            raise ServiceError(
                503, "HSM_DRIVER_UNAVAILABLE", "PKCS#11 support requires the optional PyKCS11 dependency.",
            ) from exc
        return PyKCS11

    @staticmethod
    def _string(value: dict[str, Any], name: str, maximum: int) -> str:
        result = value.get(name)
        if not isinstance(result, str) or not result or len(result) > maximum:
            raise ServiceError(503, "HSM_CONFIGURATION_INVALID", f"PKCS#11 {name} is invalid.")
        return result

    @staticmethod
    def _integer(value: dict[str, Any], name: str, minimum: int) -> int:
        result = value.get(name)
        if isinstance(result, bool) or not isinstance(result, int) or not minimum <= result <= 2**63 - 1:
            raise ServiceError(503, "HSM_CONFIGURATION_INVALID", f"PKCS#11 {name} is invalid.")
        return result

    @staticmethod
    def _read_pin(path: Any) -> str:
        if not isinstance(path, str) or not path:
            raise ServiceError(503, "HSM_CONFIGURATION_INVALID", "A PKCS#11 pinFile is required.")
        try:
            raw = Path(path).read_bytes()
            if not 1 <= len(raw) <= 256 or b"\x00" in raw:
                raise ValueError("PIN size")
            return raw.rstrip(b"\r\n").decode("utf-8")
        except (OSError, ValueError, UnicodeError) as exc:
            raise ServiceError(503, "HSM_CREDENTIAL_UNAVAILABLE", "The HSM credential file is unavailable or invalid.") from exc

    def _parse_keys(self, values: Any) -> dict[str, KeyProfile]:
        if not isinstance(values, dict) or not 1 <= len(values) <= 64:
            raise ServiceError(503, "HSM_CONFIGURATION_INVALID", "At least one bounded HSM key profile is required.")
        result: dict[str, KeyProfile] = {}
        for key_id, value in values.items():
            if not isinstance(key_id, str) or not 1 <= len(key_id) <= 128 or not isinstance(value, dict):
                raise ServiceError(503, "HSM_CONFIGURATION_INVALID", "HSM key identifier is invalid.")
            label = self._string(value, "label", 256)
            public_path = value.get("publicKeyFile")
            expected_hash = value.get("publicKeySha256")
            if not isinstance(public_path, str) or not isinstance(expected_hash, str) or len(expected_hash) != 64:
                raise ServiceError(503, "HSM_CONFIGURATION_INVALID", "Pinned public-key file and digest are required.")
            try:
                public_pem = Path(public_path).read_bytes()
                if len(public_pem) > 65_536 or hashlib.sha256(public_pem).hexdigest() != expected_hash:
                    raise ValueError("public key digest mismatch")
                serialization.load_pem_public_key(public_pem)
            except (OSError, ValueError) as exc:
                raise ServiceError(503, "HSM_PUBLIC_KEY_INVALID", "A pinned HSM public key is invalid.") from exc
            mechanisms = self._parse_mechanisms(value.get("mechanisms"))
            result[key_id] = KeyProfile(label, public_pem, mechanisms)
        return result

    def _parse_mechanisms(self, values: Any) -> dict[str, MechanismProfile]:
        if not isinstance(values, dict) or not values:
            raise ServiceError(503, "HSM_CONFIGURATION_INVALID", "Each HSM key requires an explicit mechanism allowlist.")
        result = {}
        for name, value in values.items():
            if not isinstance(name, str) or not name or len(name) > 128 or not isinstance(value, dict):
                raise ServiceError(503, "HSM_CONFIGURATION_INVALID", "HSM mechanism profile is invalid.")
            selector = value.get("mechanism")
            if isinstance(selector, str) and selector in NAMED_MECHANISMS:
                try:
                    mechanism = getattr(self.module, NAMED_MECHANISMS[selector])
                except AttributeError as exc:
                    raise ServiceError(503, "HSM_MECHANISM_UNSUPPORTED", "The PKCS#11 driver lacks a configured mechanism.") from exc
            elif isinstance(selector, int) and not isinstance(selector, bool) and 0 <= selector <= 2**63 - 1:
                mechanism = selector
            else:
                raise ServiceError(503, "HSM_CONFIGURATION_INVALID", "Mechanism must be an approved name or reviewed numeric identifier.")
            input_mode = value.get("input", "message")
            encoding = value.get("signatureEncoding", "raw")
            scalar_bytes = value.get("rawScalarBytes")
            if input_mode not in {"message", "sha256"} or encoding not in {"raw", "ecdsa-der"}:
                raise ServiceError(503, "HSM_CONFIGURATION_INVALID", "Mechanism input or signature encoding is invalid.")
            if encoding == "ecdsa-der" and (not isinstance(scalar_bytes, int) or not 1 <= scalar_bytes <= 1024):
                raise ServiceError(503, "HSM_CONFIGURATION_INVALID", "ECDSA raw scalar size is required and bounded.")
            result[name] = MechanismProfile(mechanism, input_mode, encoding, scalar_bytes)
        return result

    def _open_session(self):
        try:
            slots = self.lib.getSlotList()
            if self.slot_id not in slots:
                raise ValueError("configured slot absent")
            token = self.lib.getTokenInfo(self.slot_id)
            if self.expected_token_serial is not None and token.serialNumber.strip() != self.expected_token_serial.strip():
                raise ValueError("token serial mismatch")
            if self.expected_token_label is not None and token.label.strip() != self.expected_token_label.strip():
                raise ValueError("token label mismatch")
            session = self.lib.openSession(self.slot_id, self.module.CKF_SERIAL_SESSION)
            try:
                session.login(self.pin, self.module.CKU_USER)
            except Exception:
                try:
                    session.closeSession()
                except Exception:
                    pass
                raise
            return session
        except Exception as exc:
            raise ServiceError(503, "HSM_UNAVAILABLE", "HSM session or token validation failed.", retryable=True) from exc

    def _private_key(self, session, label: str):
        try:
            objects = session.findObjects([
                (self.module.CKA_CLASS, self.module.CKO_PRIVATE_KEY),
                (self.module.CKA_LABEL, label),
                (self.module.CKA_SIGN, True),
            ])
            if len(objects) != 1:
                raise ServiceError(503, "HSM_KEY_UNAVAILABLE", "Exactly one authorized HSM signing object is required.", retryable=True)
            handle = objects[0]
            attributes = session.getAttributeValue(handle, [
                self.module.CKA_EXTRACTABLE, self.module.CKA_SENSITIVE,
                self.module.CKA_NEVER_EXTRACTABLE, self.module.CKA_SIGN,
            ])
            if attributes != [False, True, True, True]:
                raise ServiceError(503, "HSM_KEY_CUSTODY_INVALID", "HSM signing object lacks required non-exportable attributes.")
            return handle
        except ServiceError:
            raise
        except Exception as exc:
            raise ServiceError(503, "HSM_KEY_UNAVAILABLE", "HSM signing object lookup failed.", retryable=True) from exc

    @staticmethod
    def _close(session) -> None:
        try:
            session.logout()
        except Exception:
            pass
        try:
            session.closeSession()
        except Exception:
            pass

    def sign(self, key_id: str, message: bytes, mechanism: str) -> bytes:
        profile = self.keys.get(key_id)
        if profile is None:
            raise ServiceError(403, "KEY_DENIED", "Key is not available to this adapter.")
        selected = profile.mechanisms.get(mechanism)
        if selected is None:
            raise ServiceError(403, "MECHANISM_DENIED", "Mechanism is not allowed for this HSM key.")
        if not isinstance(message, bytes) or len(message) > 16 * 1024 * 1024:
            raise ServiceError(400, "HSM_MESSAGE_INVALID", "HSM message must be bounded bytes.")
        with self._lock:
            session = self._open_session()
            try:
                handle = self._private_key(session, profile.label)
                payload = hashlib.sha256(message).digest() if selected.input_mode == "sha256" else message
                try:
                    signature = bytes(session.sign(handle, payload, self.module.Mechanism(selected.value)))
                except Exception as exc:
                    raise ServiceError(
                        503, "SIGNING_RECONCILIATION_REQUIRED",
                        "HSM signing outcome is uncertain; automatic retry is forbidden.", retryable=False,
                    ) from exc
            finally:
                self._close(session)
        if selected.signature_encoding == "ecdsa-der":
            size = selected.raw_scalar_bytes or 0
            if len(signature) != 2 * size:
                raise ServiceError(503, "HSM_SIGNATURE_INVALID", "HSM returned an invalid raw ECDSA signature length.", retryable=False)
            r = int.from_bytes(signature[:size], "big")
            s = int.from_bytes(signature[size:], "big")
            return utils.encode_dss_signature(r, s)
        return signature

    def public_key(self, key_id: str) -> bytes:
        try:
            return self.keys[key_id].public_key_pem
        except KeyError as exc:
            raise ServiceError(404, "KEY_NOT_FOUND", "HSM public key is unavailable.") from exc

    def ready(self) -> bool:
        try:
            with self._lock:
                session = self._open_session()
                try:
                    for profile in self.keys.values():
                        self._private_key(session, profile.label)
                finally:
                    self._close(session)
            return True
        except Exception:
            return False
