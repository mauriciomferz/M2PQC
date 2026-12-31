from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .errors import ServiceError


def verify_public_signature(public_pem: bytes, mechanism: str, message: bytes, signature: bytes) -> None:
    """Verify a deliberately small, explicit classical mechanism set.

    PQC verification is added only with a reviewed provider and exact standardized
    mechanism/encoding profile. Unknown names never fall back to another algorithm.
    """
    try:
        public = serialization.load_pem_public_key(public_pem)
    except (ValueError, TypeError) as exc:
        raise ServiceError(503, "VERIFIER_PROVIDER_INVALID", "The configured public key is invalid.") from exc
    try:
        if mechanism in {"Ed25519", "CKM_EDDSA"} and isinstance(public, Ed25519PublicKey):
            public.verify(signature, message)
        elif mechanism in {"RSA-SHA256", "CKM_SHA256_RSA_PKCS"} and isinstance(public, rsa.RSAPublicKey):
            public.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
        elif mechanism in {"ECDSA-SHA256", "CKM_ECDSA_SHA256"} and isinstance(public, ec.EllipticCurvePublicKey):
            public.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        else:
            raise ServiceError(503, "VERIFIER_PROVIDER_INVALID", "The signature verification profile is not implemented.")
    except InvalidSignature as exc:
        raise ServiceError(422, "OUTPUT_SIGNATURE_INVALID", "Independent signature verification failed.") from exc
