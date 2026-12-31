#!/usr/bin/env python3
"""Offline structural checks for the proposed OpenAPI contract.

This is deliberately small and dependency-light. It verifies YAML parsing, local
references, path parameters, operation IDs, and security schemes; it does not replace
an OpenAPI linter, implementation tests, or production qualification.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent
SPEC_PATH = ROOT / "openapi.yaml"
HTTP_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
ERRORS: list[str] = []


def fail(message: str) -> None:
    ERRORS.append(message)


def resolve_pointer(document: dict[str, Any], reference: str) -> Any:
    if not reference.startswith("#/"):
        fail(f"Only local references are allowed: {reference}")
        return None
    current: Any = document
    for raw_part in reference[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, dict) or part not in current:
            fail(f"Unresolved reference: {reference}")
            return None
        current = current[part]
    return current


def walk(value: Any, location: str = "$") -> None:
    if isinstance(value, dict):
        reference = value.get("$ref")
        if reference is not None:
            if not isinstance(reference, str):
                fail(f"Non-string $ref at {location}")
            else:
                resolve_pointer(SPEC, reference)
        for key, child in value.items():
            walk(child, f"{location}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            walk(child, f"{location}[{index}]")


def main() -> int:
    try:
        SPEC = yaml.safe_load(SPEC_PATH.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        print(f"FAIL: cannot parse {SPEC_PATH}: {exc}", file=sys.stderr)
        return 1

    if not isinstance(SPEC, dict):
        print("FAIL: OpenAPI root must be an object", file=sys.stderr)
        return 1

    # Make the document available to the reference walker without global mutation
    # at import time, which keeps this script straightforward to unit test later.
    globals()["SPEC"] = SPEC

    if SPEC.get("openapi") != "3.1.0":
        fail("Expected OpenAPI 3.1.0")
    if not SPEC.get("info", {}).get("version"):
        fail("Missing info.version")

    operation_ids: dict[str, str] = {}
    security_schemes = SPEC.get("components", {}).get("securitySchemes", {})

    for path, path_item in SPEC.get("paths", {}).items():
        declared = set(re.findall(r"\{([^{}]+)\}", path))
        if not isinstance(path_item, dict):
            fail(f"Path item is not an object: {path}")
            continue
        for method, operation in path_item.items():
            if method not in HTTP_METHODS:
                continue
            where = f"{method.upper()} {path}"
            if not isinstance(operation, dict):
                fail(f"Operation is not an object: {where}")
                continue
            operation_id = operation.get("operationId")
            if not operation_id:
                fail(f"Missing operationId: {where}")
            elif operation_id in operation_ids:
                fail(f"Duplicate operationId {operation_id}: {where} and {operation_ids[operation_id]}")
            else:
                operation_ids[operation_id] = where
            if "responses" not in operation:
                fail(f"Missing responses: {where}")

            used = set()
            for parameter in operation.get("parameters", []):
                target = parameter
                if "$ref" in parameter:
                    target = resolve_pointer(SPEC, parameter["$ref"]) or {}
                if target.get("in") == "path":
                    used.add(target.get("name"))
                    if target.get("required") is not True:
                        fail(f"Path parameter must be required: {where} {target.get('name')}")
            if declared != used:
                fail(f"Path parameter mismatch at {where}: declared={sorted(declared)}, used={sorted(used)}")

            requirements = operation.get("security", SPEC.get("security", []))
            for requirement in requirements:
                for scheme in requirement:
                    if scheme not in security_schemes:
                        fail(f"Unknown security scheme {scheme}: {where}")

    walk(SPEC)

    if ERRORS:
        for error in ERRORS:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1

    summary = {
        "result": "PASS",
        "openapi": SPEC["openapi"],
        "paths": len(SPEC.get("paths", {})),
        "operations": len(operation_ids),
        "schemas": len(SPEC.get("components", {}).get("schemas", {})),
        "note": "Structural checks only; not a production-readiness assessment.",
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
