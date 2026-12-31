from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .errors import ServiceError
from .pqc_token import verify_hybrid_token
from .softhsm_vault import SoftHSMTokenVault, read_public_key_file


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="m2pqc-pqc-token",
        description="Local hybrid Ed25519 + ML-DSA-65 tokens with a SoftHSM development vault.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    initialize = commands.add_parser("init", help="Create a new SoftHSM token and vault without overwriting an existing one.")
    initialize.add_argument("--root", type=Path, default=Path("var/softhsm"))
    issue = commands.add_parser("issue", help="Issue a hybrid token; stdout contains only the token.")
    issue.add_argument("--root", type=Path, default=Path("var/softhsm"))
    issue.add_argument("--subject", required=True)
    issue.add_argument("--issuer", required=True)
    issue.add_argument("--audience", required=True)
    issue.add_argument("--lifetime", type=int, default=300)
    verify = commands.add_parser("verify", help="Verify using a public-key document; no vault or PIN is loaded.")
    verify.add_argument("--public-key", type=Path, required=True)
    verify.add_argument("--token-file", type=Path, help="Read the token from a file instead of stdin.")
    verify.add_argument("--issuer", required=True)
    verify.add_argument("--audience", required=True)
    verify.add_argument("--leeway", type=int, default=0)
    verify.add_argument("--now", type=int, help="Fixed Unix time for deterministic qualification tests.")
    status = commands.add_parser("status", help="Check non-exportable key objects and show explicit custody limits.")
    status.add_argument("--root", type=Path, default=Path("var/softhsm"))
    return parser


def _token(path: Path | None) -> str:
    if path is None:
        raw = sys.stdin.buffer.read(16 * 1024 + 1)
    else:
        info = path.lstat()
        if not path.is_file() or path.is_symlink() or info.st_size > 16 * 1024:
            raise ServiceError(400, "TOKEN_INPUT_INVALID", "The token file must be a bounded regular file.")
        raw = path.read_bytes()
    if len(raw) > 16 * 1024:
        raise ServiceError(400, "TOKEN_INPUT_INVALID", "The token input exceeds 16 KiB.")
    try:
        return raw.decode("ascii").strip()
    except UnicodeError as exc:
        raise ServiceError(400, "TOKEN_INPUT_INVALID", "The token must be ASCII.") from exc


def main(argv: list[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        if arguments.command == "init":
            public = SoftHSMTokenVault.initialize(arguments.root)
            print(json.dumps({
                "result": "PASS", "publicKeyFile": str((arguments.root / "public-key.json").resolve()),
                "publicKey": public, "automaticRotation": False, "hardwarePqcSigning": False,
                "custody": "SoftHSM development key storage; ML-DSA is software-unwrapped and signed inside the local vault operation.",
            }, indent=2))
            return 0
        if arguments.command == "issue":
            token = SoftHSMTokenVault(arguments.root).issue(
                subject=arguments.subject, issuer=arguments.issuer, audience=arguments.audience,
                lifetime_seconds=arguments.lifetime,
            )
            print(token)
            return 0
        if arguments.command == "verify":
            result = verify_hybrid_token(
                _token(arguments.token_file), read_public_key_file(arguments.public_key),
                expected_issuer=arguments.issuer, expected_audience=arguments.audience,
                now=arguments.now, leeway_seconds=arguments.leeway,
            )
            print(json.dumps({"result": "PASS", **result}, indent=2))
            return 0
        if arguments.command == "status":
            print(json.dumps(SoftHSMTokenVault(arguments.root).status(), indent=2))
            return 0
        raise ServiceError(400, "COMMAND_INVALID", "The command is invalid.")
    except ServiceError as exc:
        print(json.dumps({"result": "FAIL", "code": exc.code, "detail": exc.detail, "retryable": exc.retryable}), file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError):
        print(json.dumps({"result": "FAIL", "code": "OPERATION_FAILED", "detail": "The operation failed without a fallback."}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
