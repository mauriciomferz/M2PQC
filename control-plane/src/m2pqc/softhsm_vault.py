from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .errors import ServiceError
from .models import canonical_json
from .pkcs11_hsm import PKCS11HSM
from .pqc_provider import NodeMLDSA65
from .pqc_token import derive_key_id, prepare_token, public_key_document, verify_hybrid_token


VAULT_SCHEMA = "m2pqc-local-token-vault-v1"
WRAP_SCHEMA = "m2pqc-seed-wrap-v1"
WRAPPING_PROFILE = "AES-256-GCM-SOFTHSM"
TOKEN_LABEL = "m2pqc-local-token-v1"
CLASSICAL_LABEL = "m2pqc-token-ed25519-v1"
SEAL_LABEL = "m2pqc-token-seed-aes256-v1"
PUBLIC_FILE = "public-key.json"


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(value: Any, length: int) -> bytes:
    if not isinstance(value, str):
        raise ServiceError(503, "VAULT_STATE_INVALID", "The vault state encoding is invalid.")
    try:
        result = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ServiceError(503, "VAULT_STATE_INVALID", "The vault state encoding is invalid.") from exc
    if len(result) != length or _b64(result) != value:
        raise ServiceError(503, "VAULT_STATE_INVALID", "The vault state encoding is invalid.")
    return result


def _new_file(path: Path, data: bytes, mode: int) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def _read_file(path: Path, maximum: int, *, private: bool) -> bytes:
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_size > maximum:
            raise ValueError("not a bounded regular file")
        if private and info.st_mode & 0o077:
            raise ValueError("private file permissions are too broad")
        return path.read_bytes()
    except (OSError, ValueError) as exc:
        raise ServiceError(503, "VAULT_STATE_UNAVAILABLE", "A required vault file is unavailable or unsafe.") from exc


def read_public_key_file(path: Path) -> dict[str, Any]:
    try:
        raw = _read_file(path, 16 * 1024, private=False)
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        if not isinstance(value, dict) or canonical_json(value) != raw:
            raise ValueError("public document is not canonical")
        return value
    except ServiceError:
        raise
    except (ValueError, UnicodeError, json.JSONDecodeError) as exc:
        raise ServiceError(503, "VAULT_PUBLIC_KEY_INVALID", "The exported public verification document is invalid.") from exc


def read_public_document(root: Path) -> dict[str, Any]:
    return read_public_key_file(root / PUBLIC_FILE)


class SoftHSMTokenVault:
    """Persistent local development token issuer with a real PKCS#11 custody boundary.

    Ed25519 and AES-256 wrapping objects are non-exportable SoftHSM objects. The
    32-byte ML-DSA seed is AES-GCM wrapped at rest, then unwrapped only for a local
    Node/OpenSSL signing process. This is NOT hardware-sealed PQC signing.
    """

    def __init__(self, root: Path, *, provider: NodeMLDSA65 | None = None, module: Any | None = None) -> None:
        self.root = root.resolve()
        self.provider = provider or NodeMLDSA65()
        self.module = module or self._import_module()
        self.library_path = self._library_path()
        os.environ["SOFTHSM2_CONF"] = str(self.root / "softhsm2.conf")
        self._lib: Any | None = None

    @staticmethod
    def _import_module() -> Any:
        try:
            import PyKCS11
        except ImportError as exc:
            raise ServiceError(503, "HSM_DRIVER_UNAVAILABLE", "PyKCS11 is required for the local SoftHSM vault.") from exc
        return PyKCS11

    @staticmethod
    def _library_path() -> Path:
        candidates = [
            Path(os.environ["M2PQC_SOFTHSM_LIBRARY"]) if os.environ.get("M2PQC_SOFTHSM_LIBRARY") else None,
            Path("/opt/homebrew/lib/softhsm/libsofthsm2.so"),
            Path("/usr/local/lib/softhsm/libsofthsm2.so"),
            Path("/usr/lib/softhsm/libsofthsm2.so"),
            Path("/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"),
        ]
        for candidate in candidates:
            if candidate is not None and candidate.is_file():
                return candidate
        raise ServiceError(503, "HSM_DRIVER_UNAVAILABLE", "Set M2PQC_SOFTHSM_LIBRARY to the SoftHSM PKCS#11 library.")

    @classmethod
    def initialize(cls, root: Path, *, provider: NodeMLDSA65 | None = None) -> dict[str, Any]:
        if root.exists():
            raise ServiceError(409, "VAULT_ALREADY_EXISTS", "Choose a new vault directory; initialization never overwrites keys.")
        root.mkdir(parents=True, mode=0o700)
        (root / "tokens").mkdir(mode=0o700)
        os.chmod(root, 0o700)
        config = (
            f"directories.tokendir = {root.resolve() / 'tokens'}\n"
            "objectstore.backend = file\nlog.level = ERROR\nslots.removable = false\n"
        ).encode("utf-8")
        _new_file(root / "softhsm2.conf", config, 0o600)
        user_pin = secrets.token_urlsafe(24)
        so_pin = secrets.token_urlsafe(32)
        _new_file(root / "user-pin", user_pin.encode("ascii") + b"\n", 0o600)
        _new_file(root / "so-pin", so_pin.encode("ascii") + b"\n", 0o600)
        vault = cls(root, provider=provider)
        utility = shutil.which("softhsm2-util")
        if not utility:
            raise ServiceError(503, "HSM_DRIVER_UNAVAILABLE", "softhsm2-util is required for one-time token initialization.")
        environment = dict(os.environ)
        environment["SOFTHSM2_CONF"] = str(root / "softhsm2.conf")
        try:
            result = subprocess.run(
                [utility, "--init-token", "--free", "--label", TOKEN_LABEL, "--pin", user_pin, "--so-pin", so_pin],
                capture_output=True, timeout=20, check=False, shell=False, env=environment,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ServiceError(503, "VAULT_INITIALIZATION_FAILED", "SoftHSM token initialization failed.") from exc
        if result.returncode != 0:
            raise ServiceError(503, "VAULT_INITIALIZATION_FAILED", "SoftHSM token initialization failed; no fallback was used.")
        return vault._generate_key_state()

    def _pin(self) -> str:
        raw = _read_file(self.root / "user-pin", 256, private=True).rstrip(b"\r\n")
        try:
            return raw.decode("utf-8")
        except UnicodeError as exc:
            raise ServiceError(503, "HSM_CREDENTIAL_UNAVAILABLE", "The vault PIN file is invalid.") from exc

    def _library(self) -> Any:
        if self._lib is None:
            lib = self.module.PyKCS11Lib()
            try:
                lib.load(str(self.library_path))
            except Exception as exc:
                raise ServiceError(503, "HSM_DRIVER_UNAVAILABLE", "The SoftHSM PKCS#11 library could not be loaded.") from exc
            self._lib = lib
        return self._lib

    def _token(self, expected_serial: str | None = None) -> tuple[int, str]:
        try:
            matches = []
            for slot in self._library().getSlotList():
                token = self._library().getTokenInfo(slot)
                if token.label.strip() == TOKEN_LABEL and (expected_serial is None or token.serialNumber.strip() == expected_serial):
                    matches.append((slot, token.serialNumber.strip()))
            if len(matches) != 1:
                raise ValueError("exactly one matching initialized token required")
            return matches[0]
        except Exception as exc:
            raise ServiceError(503, "HSM_UNAVAILABLE", "The initialized M2PQC SoftHSM token is unavailable.", retryable=True) from exc

    def _session(self, slot: int, *, rw: bool = False) -> Any:
        flags = self.module.CKF_SERIAL_SESSION | (self.module.CKF_RW_SESSION if rw else 0)
        try:
            session = self._library().openSession(slot, flags)
            session.login(self._pin(), self.module.CKU_USER)
            return session
        except Exception as exc:
            raise ServiceError(503, "HSM_UNAVAILABLE", "The SoftHSM session could not be opened.", retryable=True) from exc

    @staticmethod
    def _close(session: Any) -> None:
        try:
            session.logout()
        except Exception:
            pass
        try:
            session.closeSession()
        except Exception:
            pass

    def _seal_key(self, session: Any) -> Any:
        try:
            objects = session.findObjects([
                (self.module.CKA_CLASS, self.module.CKO_SECRET_KEY),
                (self.module.CKA_LABEL, SEAL_LABEL), (self.module.CKA_DECRYPT, True),
            ])
            if len(objects) != 1:
                raise ValueError("one wrapping key required")
            attributes = session.getAttributeValue(objects[0], [
                self.module.CKA_EXTRACTABLE, self.module.CKA_SENSITIVE, self.module.CKA_NEVER_EXTRACTABLE,
                self.module.CKA_ENCRYPT, self.module.CKA_DECRYPT, self.module.CKA_VALUE_LEN,
            ])
            if attributes != [False, True, True, True, True, 32]:
                raise ServiceError(503, "HSM_KEY_CUSTODY_INVALID", "The AES wrapping object lacks required non-exportable attributes.")
            return objects[0]
        except ServiceError:
            raise
        except Exception as exc:
            raise ServiceError(503, "HSM_KEY_UNAVAILABLE", "The AES wrapping key is unavailable.", retryable=True) from exc

    @staticmethod
    def _aad(key_id: str, public_digest: str) -> bytes:
        return canonical_json({
            "schemaVersion": WRAP_SCHEMA, "keyId": key_id,
            "wrappingProfile": WRAPPING_PROFILE, "publicKeySha256": public_digest,
        })

    def _generate_key_state(self) -> dict[str, Any]:
        slot, serial = self._token()
        session = self._session(slot, rw=True)
        seed = bytearray(secrets.token_bytes(32))
        try:
            public_template = [
                (self.module.CKA_CLASS, self.module.CKO_PUBLIC_KEY),
                (self.module.CKA_KEY_TYPE, self.module.CKK_EC_EDWARDS),
                (self.module.CKA_TOKEN, True), (self.module.CKA_VERIFY, True),
                (self.module.CKA_LABEL, CLASSICAL_LABEL), (self.module.CKA_ID, b"m2pqc-token-ed25519-v1"),
                (self.module.CKA_EC_PARAMS, bytes.fromhex("06032b6570")),
            ]
            private_template = [
                (self.module.CKA_CLASS, self.module.CKO_PRIVATE_KEY),
                (self.module.CKA_KEY_TYPE, self.module.CKK_EC_EDWARDS),
                (self.module.CKA_TOKEN, True), (self.module.CKA_PRIVATE, True),
                (self.module.CKA_SENSITIVE, True), (self.module.CKA_EXTRACTABLE, False),
                (self.module.CKA_SIGN, True), (self.module.CKA_LABEL, CLASSICAL_LABEL),
                (self.module.CKA_ID, b"m2pqc-token-ed25519-v1"),
            ]
            public_handle, _private_handle = session.generateKeyPair(
                public_template, private_template, self.module.Mechanism(self.module.CKM_EC_EDWARDS_KEY_PAIR_GEN),
            )
            point = bytes(session.getAttributeValue(public_handle, [self.module.CKA_EC_POINT])[0])
            if len(point) == 34 and point[:2] == b"\x04\x20":
                point = point[2:]
            if len(point) != 32:
                raise ValueError("Ed25519 public point length")
            classical_public = Ed25519PublicKey.from_public_bytes(point)
            classical_der = classical_public.public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            seal_handle = session.generateKey([
                (self.module.CKA_CLASS, self.module.CKO_SECRET_KEY),
                (self.module.CKA_KEY_TYPE, self.module.CKK_AES),
                (self.module.CKA_VALUE_LEN, 32), (self.module.CKA_TOKEN, True),
                (self.module.CKA_PRIVATE, True), (self.module.CKA_SENSITIVE, True),
                (self.module.CKA_EXTRACTABLE, False), (self.module.CKA_ENCRYPT, True),
                (self.module.CKA_DECRYPT, True), (self.module.CKA_LABEL, SEAL_LABEL),
                (self.module.CKA_ID, b"m2pqc-token-seed-aes256-v1"),
            ], self.module.Mechanism(self.module.CKM_AES_KEY_GEN))
            pqc_der = self.provider.public_key(bytes(seed))
            key_id = derive_key_id(classical_der, pqc_der)
            public_document = public_key_document(key_id, classical_der, pqc_der)
            public_raw = canonical_json(public_document)
            public_digest = hashlib.sha256(public_raw).hexdigest()
            aad = self._aad(key_id, public_digest)
            nonce = secrets.token_bytes(12)
            mechanism = self.module.AES_GCM_Mechanism(nonce, aad, 128)
            wrapped = bytes(session.encrypt(seal_handle, bytes(seed), mechanism))
            if len(wrapped) != 48:
                raise ValueError("AES-GCM wrapped seed length")
            probe = self.provider.sign(bytes(seed), b"M2PQC-VAULT-INITIALIZATION-V1")
            if probe[1] != pqc_der or not self.provider.verify(pqc_der, b"M2PQC-VAULT-INITIALIZATION-V1", probe[0]):
                raise ValueError("PQC initialization self-test")
            state = {
                "schemaVersion": VAULT_SCHEMA, "keyId": key_id, "tokenLabel": TOKEN_LABEL,
                "tokenSerial": serial, "classicalKeyLabel": CLASSICAL_LABEL,
                "wrappingKeyLabel": SEAL_LABEL, "wrappingProfile": WRAPPING_PROFILE,
                "publicKeySha256": public_digest,
                "wrappedSeed": {"nonce": _b64(nonce), "ciphertext": _b64(wrapped), "aadSha256": hashlib.sha256(aad).hexdigest()},
            }
            classical_pem = classical_public.public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            _new_file(self.root / "classical-public.pem", classical_pem, 0o644)
            _new_file(self.root / PUBLIC_FILE, public_raw, 0o644)
            _new_file(self.root / "vault-state.json", canonical_json(state), 0o600)
            _new_file(self.root / "hsm.json", canonical_json({
                "libraryPath": str(self.library_path), "slotId": slot,
                "tokenSerial": serial, "tokenLabel": TOKEN_LABEL, "pinFile": str(self.root / "user-pin"),
                "keys": {key_id: {
                    "label": CLASSICAL_LABEL, "publicKeyFile": str(self.root / "classical-public.pem"),
                    "publicKeySha256": hashlib.sha256(classical_pem).hexdigest(),
                    "mechanisms": {"Ed25519": {"mechanism": "CKM_EDDSA"}},
                }},
            }), 0o600)
            return public_document
        except ServiceError:
            raise
        except Exception as exc:
            raise ServiceError(503, "VAULT_INITIALIZATION_FAILED", "Vault key generation or its self-test failed; no fallback was used.") from exc
        finally:
            seed[:] = b"\x00" * len(seed)
            self._close(session)

    def _state(self) -> tuple[dict[str, Any], dict[str, Any]]:
        try:
            raw = _read_file(self.root / "vault-state.json", 16 * 1024, private=True)
            state = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        except ServiceError:
            raise
        except (ValueError, UnicodeError, json.JSONDecodeError) as exc:
            raise ServiceError(503, "VAULT_STATE_INVALID", "The vault state is invalid.") from exc
        expected = {
            "schemaVersion", "keyId", "tokenLabel", "tokenSerial", "classicalKeyLabel",
            "wrappingKeyLabel", "wrappingProfile", "publicKeySha256", "wrappedSeed",
        }
        if not isinstance(state, dict) or set(state) != expected:
            raise ServiceError(503, "VAULT_STATE_INVALID", "The vault state schema is invalid.")
        if state["schemaVersion"] != VAULT_SCHEMA or state["tokenLabel"] != TOKEN_LABEL:
            raise ServiceError(503, "VAULT_STATE_INVALID", "The vault state profile is invalid.")
        if state["classicalKeyLabel"] != CLASSICAL_LABEL or state["wrappingKeyLabel"] != SEAL_LABEL or state["wrappingProfile"] != WRAPPING_PROFILE:
            raise ServiceError(503, "VAULT_STATE_INVALID", "The vault key profile is invalid.")
        public_document = read_public_document(self.root)
        public_raw = canonical_json(public_document)
        digest = hashlib.sha256(public_raw).hexdigest()
        if not isinstance(state["publicKeySha256"], str) or not secrets.compare_digest(state["publicKeySha256"], digest):
            raise ServiceError(503, "VAULT_STATE_INVALID", "The public key does not match the authenticated vault state.")
        if public_document["keyId"] != state["keyId"]:
            raise ServiceError(503, "VAULT_STATE_INVALID", "The vault key identifier is inconsistent.")
        aad = self._aad(state["keyId"], digest)
        wrapped = state["wrappedSeed"]
        if not isinstance(wrapped, dict) or set(wrapped) != {"nonce", "ciphertext", "aadSha256"}:
            raise ServiceError(503, "VAULT_STATE_INVALID", "The wrapped seed descriptor is invalid.")
        if not isinstance(wrapped["aadSha256"], str) or not secrets.compare_digest(wrapped["aadSha256"], hashlib.sha256(aad).hexdigest()):
            raise ServiceError(503, "VAULT_STATE_INVALID", "The wrapped seed authentication data is invalid.")
        return state, public_document

    def _hsm(self, state: dict[str, Any]) -> PKCS11HSM:
        slot, _serial = self._token(state["tokenSerial"])
        config_path = self.root / "hsm.json"
        try:
            config = json.loads(_read_file(config_path, 16 * 1024, private=True).decode("utf-8"), object_pairs_hook=_unique)
        except (ValueError, UnicodeError, json.JSONDecodeError) as exc:
            raise ServiceError(503, "HSM_CONFIGURATION_INVALID", "The local HSM configuration is invalid.") from exc
        config["slotId"] = slot
        return PKCS11HSM(config)

    def _unwrap_seed(self, state: dict[str, Any]) -> bytearray:
        slot, _serial = self._token(state["tokenSerial"])
        session = self._session(slot)
        try:
            wrapped = state["wrappedSeed"]
            nonce = _unb64(wrapped["nonce"], 12)
            ciphertext = _unb64(wrapped["ciphertext"], 48)
            aad = self._aad(state["keyId"], state["publicKeySha256"])
            key = self._seal_key(session)
            mechanism = self.module.AES_GCM_Mechanism(nonce, aad, 128)
            opened = bytes(session.decrypt(key, ciphertext, mechanism))
            if len(opened) != 32:
                raise ValueError("unwrapped seed length")
            return bytearray(opened)
        except ServiceError:
            raise
        except Exception as exc:
            raise ServiceError(503, "VAULT_UNWRAP_FAILED", "The ML-DSA seed could not be authenticated and unwrapped.", retryable=False) from exc
        finally:
            self._close(session)

    def public_document(self) -> dict[str, Any]:
        return self._state()[1]

    def issue(
        self, *, subject: str, issuer: str, audience: str,
        lifetime_seconds: int = 300, now: int | None = None,
        token_id: str | None = None,
    ) -> str:
        state, public_document = self._state()
        prepared = prepare_token(
            state["keyId"], subject=subject, issuer=issuer, audience=audience,
            lifetime_seconds=lifetime_seconds, now=now, token_id=token_id,
        )
        seed = self._unwrap_seed(state)
        try:
            pqc_signature, actual_public = self.provider.sign(bytes(seed), prepared.pqc_message)
            expected_public = base64.b64decode(public_document["pqc"]["subjectPublicKeyInfo"], validate=True)
            if not secrets.compare_digest(actual_public, expected_public):
                raise ServiceError(503, "VAULT_KEY_MISMATCH", "The unwrapped seed does not match the exported public key.")
        finally:
            seed[:] = b"\x00" * len(seed)
        classical_signature = self._hsm(state).sign(state["keyId"], prepared.classical_message, "Ed25519")
        token = prepared.encode(classical_signature, pqc_signature)
        verify_hybrid_token(
            token, public_document, expected_issuer=issuer, expected_audience=audience,
            now=prepared.payload["iat"], pqc_verify=self.provider.verify,
        )
        return token

    def status(self) -> dict[str, Any]:
        state, public_document = self._state()
        slot, _serial = self._token(state["tokenSerial"])
        session = self._session(slot)
        try:
            self._seal_key(session)
        finally:
            self._close(session)
        hsm_ready = self._hsm(state).ready()
        if not hsm_ready:
            raise ServiceError(503, "HSM_KEY_UNAVAILABLE", "The classical signing key failed its readiness check.")
        return {
            "status": "PASS", "keyId": state["keyId"], "mode": "hybrid",
            "algorithms": ["Ed25519", "ML-DSA-65"], "wrappingProfile": WRAPPING_PROFILE,
            "classicalKeyNonExportable": True, "wrappingKeyNonExportable": True,
            "automaticRotation": False, "hardwarePqcSigning": False,
            "publicKey": public_document,
            "limitation": "SoftHSM is a software token. The ML-DSA seed is wrapped at rest but software-unwrapped for each local signing process; this is not hardware-sealed PQC custody or production approval.",
        }
