#!/usr/bin/env python3
"""Validate an agent capability document + a panel request (stdlib only).

Usage: validate_capability.py <capability.json> [request.json]
Exit 0 = valid/compatible, 1 = invalid or rejected (FAIL/REJECT lines).
"""
import json
import sys
from pathlib import Path

FORBIDDEN = {"secret", "token", "password", "private_key", "endpoint_ip", "peer_ip"}
ARCH = {"linux-amd64", "linux-arm64"}


def _scan(obj, errors):
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in FORBIDDEN:
                errors.append(f"forbidden field: {key}")
            _scan(value, errors)
    elif isinstance(obj, list):
        for item in obj:
            _scan(item, errors)


def validate_capability(doc):
    errors = []
    if not isinstance(doc, dict):
        return ["capability document must be a JSON object"]
    _scan(doc, errors)
    if doc.get("protocol_version") != 1:
        errors.append("REJECT protocol_version_unsupported")
    if doc.get("arch") not in ARCH:
        errors.append("REJECT arch_unsupported")
    if not doc.get("agent_label"):
        errors.append("agent_label required")
    seen = set()
    for entry in doc.get("cores", []):
        core = entry.get("core")
        if core in seen:
            errors.append(f"duplicate core entry: {core}")
        seen.add(core)
        for flag in ("needs_privilege", "privilege_available", "needs_port", "can_enable"):
            if not isinstance(entry.get("flags", {}).get(flag), bool):
                errors.append(f"{core}: flag {flag} must be boolean")
        ids = [m.get("method_id") for m in entry.get("methods", [])]
        if len(ids) != len(set(ids)) or not ids:
            errors.append(f"{core}: method ids must be unique and non-empty")
    if not seen:
        errors.append("at least one core entry required")
    return errors


def validate_request(doc, request):
    errors = []
    entries = {e["core"]: e for e in doc.get("cores", [])}
    entry = entries.get(request.get("core"))
    if entry is None:
        return ["REJECT core_unknown"]
    if not entry["flags"]["can_enable"]:
        errors.append("REJECT can_enable_false")
    if entry["flags"]["needs_privilege"] and not entry["flags"]["privilege_available"]:
        errors.append("REJECT privilege_unavailable")
    methods = {m["method_id"]: m["method"] for m in entry["methods"]}
    if methods.get(request.get("method_id")) != request.get("method"):
        errors.append("REJECT method_unknown")
    return errors


def main(argv):
    doc = json.loads(Path(argv[1]).read_text())
    errors = validate_capability(doc)
    if len(argv) > 2 and not errors:
        errors += validate_request(doc, json.loads(Path(argv[2]).read_text()))
    for error in errors:
        print(f"FAIL: {error}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
