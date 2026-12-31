#!/usr/bin/env python3
"""Run the local release candidate checks; never grant production approval."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile

import yaml

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "deploy" / "kubernetes" / "baseline.yaml"
DIST = ROOT / "dist"


def run(command: list[str], *, cwd: Path = ROOT, env: dict[str, str] | None = None) -> None:
    print("+ " + " ".join(command), flush=True)
    subprocess.run(command, cwd=cwd, env=env, check=True)


def validate_migrations() -> None:
    migration_root = ROOT / "src" / "m2pqc" / "migrations" / "postgresql"
    files = sorted(migration_root.glob("*.sql"))
    assert files, "No packaged PostgreSQL migrations"
    versions = []
    for path in files:
        match = re.fullmatch(r"(\d{4})_[a-z0-9_]+\.sql", path.name)
        assert match, f"Invalid migration name: {path.name}"
        raw = path.read_bytes()
        assert raw.decode("utf-8").strip(), f"Empty migration: {path.name}"
        assert hashlib.sha256(raw).hexdigest(), "Migration digest unavailable"
        lowered = raw.decode("utf-8").lower()
        for forbidden in ("drop database", "drop schema", "truncate ", "grant all", "commit;", "rollback;"):
            assert forbidden not in lowered, f"Unsafe migration operation {forbidden!r} in {path.name}"
        versions.append(int(match.group(1)))
    assert versions == list(range(1, len(files) + 1)), "Migration versions must be contiguous and ordered"
    print(f"PASS: {len(files)} ordered, immutable migration artifacts")


def config_map(documents: list[dict], name: str) -> dict:
    return next(item for item in documents if item.get("kind") == "ConfigMap" and item["metadata"]["name"] == name)


def validate_deployment() -> None:
    documents = [item for item in yaml.safe_load_all(MANIFEST.read_text(encoding="utf-8")) if item]
    assert documents, "Empty Kubernetes baseline"
    for item in documents:
        kind = item.get("kind")
        name = item.get("metadata", {}).get("name", "")
        assert re.fullmatch(r"[a-z0-9](?:[-a-z0-9.]{0,251}[a-z0-9])?", name), f"Invalid Kubernetes resource name: {name}"
        assert kind not in {"Ingress", "IngressClass"}, "Public ingress is forbidden"
        if kind == "Service":
            assert item["spec"].get("type", "ClusterIP") == "ClusterIP", "Only internal ClusterIP services are allowed"

    workloads = [item for item in documents if item.get("kind") in {"Deployment", "Job"}]
    assert {item["metadata"]["name"].split("-replace")[0] for item in workloads} == {
        "m2pqc-api", "m2pqc-worker", "m2pqc-verifier", "m2pqc-migrations",
    }
    images = []
    for item in workloads:
        pod = item["spec"]["template"]["spec"]
        assert pod.get("automountServiceAccountToken") is False
        assert pod["securityContext"].get("runAsNonRoot") is True
        assert pod["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"
        for container in pod["containers"]:
            security = container["securityContext"]
            assert security.get("readOnlyRootFilesystem") is True
            assert security.get("allowPrivilegeEscalation") is False
            assert security["capabilities"]["drop"] == ["ALL"]
            assert container.get("resources", {}).get("limits"), "Resource limits required"
            image = container["image"]
            assert re.search(r"@sha256:[0-9a-f]{64}$", image), f"Image must be digest pinned: {image}"
            assert not image.endswith(":latest"), "Mutable latest image forbidden"
            images.append(image)
            for variable in container.get("env", []):
                assert "TOKEN" not in variable["name"], "Static bearer tokens are forbidden"
                if "valueFrom" in variable:
                    assert variable["valueFrom"]["secretKeyRef"].get("optional") is not True

    worker = next(item for item in workloads if item["metadata"]["name"] == "m2pqc-worker")
    assert "--worker" in worker["spec"]["template"]["spec"]["containers"][0]["args"]
    api = next(item for item in workloads if item["metadata"]["name"] == "m2pqc-api")
    assert "--worker" not in api["spec"]["template"]["spec"]["containers"][0]["args"]

    policies = [item for item in documents if item.get("kind") == "NetworkPolicy"]
    assert any(item["metadata"]["name"] == "default-deny" and item["spec"]["podSelector"] == {} for item in policies)
    assert any(item["metadata"]["name"] == "trusted-edge-to-api" for item in policies)

    policy = json.loads(config_map(documents, "m2pqc-production-policy")["data"]["policy.json"])
    assert len(policy["algorithmProfiles"]) == 1
    profile = next(iter(policy["algorithmProfiles"].values()))
    assert profile.get("developmentOnly") is False
    assert "development" not in policy["environments"]
    assert all(value.get("requiredApprovals", 0) >= 2 for value in policy["environments"].values())
    assert all(value.get("allowSelfApproval") is False for value in policy["environments"].values())
    assert policy.get("certificateProfiles")
    for certificate_profile in policy["certificateProfiles"].values():
        assert certificate_profile.get("developmentOnly") is False
        assert certificate_profile.get("requiredApprovals", 0) >= 2
        assert certificate_profile.get("renewalRequiresNewKey") is True
        assert certificate_profile.get("revocationModes") == ["crl"]

    auth = json.loads(config_map(documents, "m2pqc-identity")["data"]["auth.json"])
    assert auth["issuer"].startswith("https://") and auth["jwksUri"].startswith("https://")
    assert len(auth["bindings"]) >= 4
    assert any(item["kind"] == "workload" and item.get("mtlsRequired") is True for item in auth["bindings"])
    assert "token-dev" not in json.dumps(auth)

    runtime = json.loads(config_map(documents, "m2pqc-runtime")["data"]["runtime.json"])
    assert runtime["requiredWitnesses"] >= 2
    assert len(runtime["witnesses"]) >= runtime["requiredWitnesses"]
    assert all(item["url"].startswith("https://") for item in runtime["witnesses"])
    assert runtime["artifactResolver"]["type"] == "oci-digest"
    assert "artifactRoot" not in runtime and "evidenceDirectory" not in runtime
    assert runtime["evidenceStore"]["type"] == "s3-object-lock"
    assert runtime["evidenceStore"]["retentionDays"] >= 1
    assert runtime["policySecurity"]["requiredSignatures"] >= 2
    assert len(runtime["policySecurity"]["trustedSigners"]) >= 2
    assert runtime["verifier"]["url"].startswith("https://m2pqc-verifier")
    assert runtime["certificateAuthorities"]
    assert all(
        profile.get("authorityId") in runtime["certificateAuthorities"]
        for profile in policy["certificateProfiles"].values()
    )

    verifier_workload = next(item for item in workloads if item["metadata"]["name"] == "m2pqc-verifier")
    verifier_pod = verifier_workload["spec"]["template"]["spec"]
    verifier_container = verifier_pod["containers"][0]
    serialized_verifier = json.dumps(verifier_pod).lower()
    assert "m2pqc_hsm" not in serialized_verifier and "hsm-credential" not in serialized_verifier
    assert "vendor-hsm" not in serialized_verifier and "m2pqc-database" not in serialized_verifier
    assert "m2pqc.remote_verifier" in verifier_container["command"]

    verifier_config = json.loads(config_map(documents, "m2pqc-verifier-runtime")["data"]["verifier.json"])
    assert verifier_config["artifactResolver"]["type"] == "oci-digest"
    assert verifier_config["policySecurity"]["requiredSignatures"] >= 2
    assert "artifactRoot" not in verifier_config and "hsm" not in json.dumps(verifier_config).lower()
    assert any(item["metadata"]["name"] == "worker-to-independent-verifier" for item in policies)
    assert any(item["metadata"]["name"] == "independent-verifier-dependencies" for item in policies)

    hsm_text = config_map(documents, "m2pqc-hsm")["data"]["hsm.json"]
    hsm = json.loads(hsm_text)
    assert hsm.get("pinFile") and "pin" not in hsm
    assert set(hsm["keys"]) == {"production-artifact", "production-transparency", "production-receipt", "production-ca"}
    assert all(item.get("mechanisms") for item in hsm["keys"].values())
    assert "REPLACE" in MANIFEST.read_text(encoding="utf-8"), "Baseline must remain visibly a template"
    print(f"PASS: {len(documents)} private Kubernetes resources; placeholders remain deployment blockers")


def validate_package() -> Path:
    DIST.mkdir(parents=True, exist_ok=True)
    run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--wheel-dir", str(DIST), str(ROOT)])
    wheels = sorted(DIST.glob("m2pqc_control_plane-*.whl"), key=lambda item: item.stat().st_mtime)
    assert wheels, "Wheel build produced no artifact"
    wheel = wheels[-1]
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
        for version in ("0001_initial.sql", "0002_transparency.sql", "0003_certificate_lifecycle.sql", "0004_token_lifecycle.sql"):
            expected = f"m2pqc/migrations/postgresql/{version}"
            assert expected in names, f"Installed package omits {expected}"
            packaged = archive.read(expected)
            source = (ROOT / "src" / expected).read_bytes()
            assert packaged == source, f"Packaged migration differs: {expected}"
        assert "m2pqc/tls_qualification.py" in names, "Installed package omits the strict TLS qualification gate"
        assert not any("/var/" in name or name.endswith((".pem", ".key", ".p12")) for name in names)
    with tempfile.TemporaryDirectory(prefix="m2pqc-wheel-install-") as temporary:
        target = Path(temporary) / "site"
        run([sys.executable, "-m", "pip", "install", "--no-deps", "--target", str(target), str(wheel)])
        environment = dict(os.environ)
        environment["PYTHONPATH"] = str(target)
        code = (
            "from m2pqc.migrations import load_postgres_migrations; "
            "from m2pqc import tls_qualification; "
            "assert callable(tls_qualification.qualify); "
            "m=load_postgres_migrations(); assert [x.version for x in m]==['0001','0002','0003','0004']; "
            "print('PASS: installed package loaded migration versions', [x.version for x in m])"
        )
        run([sys.executable, "-c", code], cwd=Path(temporary), env=environment)
    print(f"PASS: wheel packaged and isolated installation verified: {wheel.name}")
    return wheel


def main() -> int:
    try:
        run([sys.executable, "-m", "compileall", "-q", "src", "tests"])
        run([sys.executable, "validate_openapi.py"])
        environment = dict(os.environ)
        environment["PYTHONPATH"] = str(ROOT / "src")
        run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-t", ".", "-v"], env=environment)
        validate_migrations()
        validate_deployment()
        wheel = validate_package()
    except (AssertionError, KeyError, TypeError, ValueError, OSError, zipfile.BadZipFile, yaml.YAMLError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    except subprocess.CalledProcessError as exc:
        print(f"FAIL: command exited with status {exc.returncode}", file=sys.stderr)
        return exc.returncode or 1
    print(json.dumps({
        "result": "PASS",
        "scope": "local release-candidate checks",
        "wheel": str(wheel),
        "productionApproved": False,
        "note": "Live PostgreSQL, HSM, OIDC/mTLS edge, OCI registry, Object Lock provider, independent verifier/witness operations, certificate relying parties, signed images/SBOM, deployment, resilience, and external review remain environment gates.",
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
