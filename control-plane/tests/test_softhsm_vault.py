from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from m2pqc.models import canonical_json
from m2pqc.pqc_provider import NodeMLDSA65
from m2pqc.softhsm_vault import SoftHSMTokenVault

from .helpers import TEST_TEMP_ROOT


ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parent
NODE = WORKSPACE / ".runtime" / "node-v26.15.1-darwin-arm64" / "bin" / "node"
ENABLED = os.environ.get("M2PQC_TEST_SOFTHSM") == "YES"


@unittest.skipUnless(ENABLED, "real SoftHSM tests require M2PQC_TEST_SOFTHSM=YES and the hsm extra")
class SoftHSMVaultIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="m2pqc-real-softhsm-", dir=TEST_TEMP_ROOT)
        self.base = Path(self.temporary.name)
        self.root = self.base / "vault"
        self.environment = dict(os.environ)
        self.environment["PYTHONPATH"] = str(ROOT / "src")
        self.environment["M2PQC_NODE"] = str(NODE)
        self.environment["PATH"] = f"{NODE.parent}:{self.environment.get('PATH', '')}"
        self.initialization = self.cli("init", "--root", str(self.root))
        self.public = json.loads(self.initialization.stdout)["publicKey"]

    def tearDown(self):
        self.temporary.cleanup()

    def cli(self, *arguments, check=True):
        result = subprocess.run(
            [sys.executable, "-m", "m2pqc.pqc_token_cli", *arguments],
            cwd=ROOT, env=self.environment, capture_output=True, timeout=45, check=False,
        )
        if check and result.returncode != 0:
            self.fail(f"CLI failed: {result.stderr.decode('utf-8', errors='replace')}")
        return result

    def issue(self, root=None, check=True):
        return self.cli(
            "issue", "--root", str(root or self.root), "--subject", "service:payments",
            "--issuer", "https://issuer.example.test", "--audience", "payments-api", "--lifetime", "300",
            check=check,
        )

    def test_issue_and_public_only_verify_in_separate_processes(self):
        issued = self.issue()
        token = issued.stdout.decode("ascii").strip()
        self.assertEqual(5, len(token.split(".")))
        self.assertNotIn("PRIVATE KEY", issued.stdout.decode())
        token_file = self.base / "token.jwt"
        descriptor = os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="ascii") as handle:
            handle.write(token + "\n")
        exported = self.base / "verifier-public.json"
        shutil.copyfile(self.root / "public-key.json", exported)
        verified = self.cli(
            "verify", "--public-key", str(exported), "--token-file", str(token_file),
            "--issuer", "https://issuer.example.test", "--audience", "payments-api",
        )
        result = json.loads(verified.stdout)
        self.assertEqual("PASS", result["result"])
        self.assertEqual("hybrid", result["mode"])
        self.assertEqual("service:payments", result["payload"]["sub"])
        for name in ("user-pin", "so-pin", "vault-state.json", "hsm.json"):
            self.assertEqual(0, (self.root / name).stat().st_mode & 0o077, name)
        all_output = self.initialization.stdout + issued.stdout + verified.stdout + self.initialization.stderr + issued.stderr + verified.stderr
        for pin_file in ("user-pin", "so-pin"):
            pin = (self.root / pin_file).read_text(encoding="utf-8").strip().encode()
            self.assertNotIn(pin, all_output)

    def test_altered_ciphertext_fails_authenticated_unwrap(self):
        state_path = self.root / "vault-state.json"
        state = json.loads(state_path.read_text(encoding="utf-8"))
        import base64
        raw = bytearray(base64.b64decode(state["wrappedSeed"]["ciphertext"]))
        raw[0] ^= 1
        state["wrappedSeed"]["ciphertext"] = base64.b64encode(raw).decode("ascii")
        state_path.write_bytes(canonical_json(state))
        failed = self.issue(check=False)
        self.assertNotEqual(0, failed.returncode)
        self.assertEqual("VAULT_UNWRAP_FAILED", json.loads(failed.stderr)["code"])

    def test_public_key_or_state_tampering_fails_before_signing(self):
        public_path = self.root / "public-key.json"
        public = json.loads(public_path.read_text(encoding="utf-8"))
        public["mode"] = "classical"
        public_path.write_bytes(canonical_json(public))
        failed = self.issue(check=False)
        self.assertNotEqual(0, failed.returncode)
        self.assertEqual("VAULT_STATE_INVALID", json.loads(failed.stderr)["code"])

    def test_reinitialization_never_overwrites_existing_vault(self):
        original = (self.root / "vault-state.json").read_bytes()
        failed = self.cli("init", "--root", str(self.root), check=False)
        self.assertNotEqual(0, failed.returncode)
        self.assertEqual("VAULT_ALREADY_EXISTS", json.loads(failed.stderr)["code"])
        self.assertEqual(original, (self.root / "vault-state.json").read_bytes())

    def test_real_seed_never_appears_in_persistent_artifacts(self):
        class ObservingProvider:
            def __init__(self):
                self.inner = NodeMLDSA65()
                self.seed = None

            def public_key(self, seed):
                self.seed = seed
                return self.inner.public_key(seed)

            def sign(self, seed, message):
                self.seed = seed
                return self.inner.sign(seed, message)

            def verify(self, public_key, message, signature):
                return self.inner.verify(public_key, message, signature)

        provider = ObservingProvider()
        second = self.base / "observed-vault"
        SoftHSMTokenVault.initialize(second, provider=provider)
        self.assertIsNotNone(provider.seed)
        self.assertEqual(32, len(provider.seed))
        for path in second.rglob("*"):
            if path.is_file():
                self.assertNotIn(provider.seed, path.read_bytes(), str(path))
        vault = SoftHSMTokenVault(second, provider=provider)
        token = vault.issue(
            subject="service:payments", issuer="https://issuer.example.test", audience="payments-api",
        )
        self.assertNotIn(provider.seed.hex(), token)
        status = vault.status()
        self.assertTrue(status["classicalKeyNonExportable"])
        self.assertTrue(status["wrappingKeyNonExportable"])
        self.assertFalse(status["automaticRotation"])
        self.assertFalse(status["hardwarePqcSigning"])
        self.assertFalse(hasattr(vault, "export_key"))
        self.assertFalse(hasattr(vault, "rotate"))


if __name__ == "__main__":
    unittest.main()
