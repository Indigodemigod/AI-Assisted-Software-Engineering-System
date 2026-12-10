"""Verify an exported audit bundle offline. Standard library only - no service, no database.

Usage:
    python scripts/verify_bundle.py bundle.json [--hmac-key SECRET] [--expect-digest HEX]
                                                [--expect-head-hash HEX]

What it checks
1. the bundle digest (any edit to the file is detected)
2. every record: stored payload values match their salted commitments, and (unless the bundle
   is HMAC-protected and no key is given) the record hash recomputes correctly
3. chain continuity: each record's prevHash equals the hash of the record before it, across the
   gaps of a filtered export using the content-free ``links`` stubs
4. optionally: the digest / head hash equals a value you obtained from a trusted channel

Exit code 0 = verified, 1 = problems found.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
from typing import Any


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def commitment(salt: str, value: Any) -> str:
    return hashlib.sha256(salt.encode("utf-8") + b":" + canonical_json(value)).hexdigest()


def record_hash(record: dict[str, Any], fields: list[str], key: bytes | None) -> str:
    data = canonical_json({name: record[name] for name in fields})
    if key:
        return hmac.new(key, data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()


def verify_bundle(
    bundle: dict[str, Any],
    hmac_key: bytes | None = None,
    expect_digest: str | None = None,
    expect_head_hash: str | None = None,
) -> tuple[list[str], list[str]]:
    """Return ``(errors, warnings)``. No errors means the bundle verified."""
    errors: list[str] = []
    warnings: list[str] = []

    # 1. digest over the whole bundle
    body = {k: v for k, v in bundle.items() if k != "bundleDigest"}
    digest = hashlib.sha256(canonical_json(body)).hexdigest()
    if digest != bundle.get("bundleDigest"):
        errors.append("bundleDigest does not match the bundle content (file was modified)")
    if expect_digest and digest != expect_digest:
        errors.append("bundle digest differs from the expected (trusted) digest")
    head = bundle.get("chainHead")
    if expect_head_hash and (not head or head.get("hash") != expect_head_hash):
        errors.append("chainHead hash differs from the expected (trusted) head hash")

    spec = bundle.get("spec", {})
    fields: list[str] = spec.get("hashedFields", [])
    hmac_protected = bool(spec.get("hmacProtected"))
    if hmac_protected and not hmac_key:
        warnings.append(
            "bundle is HMAC-protected and no --hmac-key was given: record hashes were NOT "
            "recomputed (commitments and links were still checked)"
        )

    # 2. per-record checks
    hashes: dict[int, tuple[str, str]] = {}
    records = bundle.get("records", [])
    for rec in records:
        seq = rec["sequence"]
        payload, salts, commitments = rec["payload"], rec["payloadSalts"], rec["payloadCommitments"]
        for name, value in payload.items():
            if name not in commitments or name not in salts:
                errors.append(f"record {seq}: field '{name}' has no commitment/salt")
            elif commitment(salts[name], value) != commitments[name]:
                errors.append(f"record {seq}: field '{name}' does not match its commitment")
        if not (hmac_protected and not hmac_key):
            key = hmac_key if hmac_protected else None
            if record_hash(rec, fields, key) != rec["hash"]:
                errors.append(f"record {seq}: hash does not match its content")
        hashes[seq] = (rec["hash"], rec["prevHash"])

    # 3. continuity (records + content-free link stubs)
    for stub in bundle.get("links", []):
        hashes[stub["sequence"]] = (stub["hash"], stub["prevHash"])
    if records:
        first, last = records[0]["sequence"], records[-1]["sequence"]
        for seq in range(first + 1, last + 1):
            if seq not in hashes:
                warnings.append(f"no proof available for sequence {seq}; continuity not checked")
                continue
            if seq - 1 in hashes and hashes[seq][1] != hashes[seq - 1][0]:
                errors.append(f"chain link broken at sequence {seq}: prevHash != hash of {seq - 1}")
    return errors, warnings


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("bundle", help="path to the exported bundle (JSON)")
    parser.add_argument("--hmac-key", help="secret used by the service (HMAC-protected bundles)")
    parser.add_argument("--expect-digest", help="bundleDigest obtained over a trusted channel")
    parser.add_argument(
        "--expect-head-hash", help="chain head hash obtained over a trusted channel"
    )
    args = parser.parse_args()

    # utf-8-sig also reads files saved with a BOM (e.g. by Windows PowerShell)
    with open(args.bundle, encoding="utf-8-sig") as handle:
        bundle = json.load(handle)
    errors, warnings = verify_bundle(
        bundle,
        args.hmac_key.encode("utf-8") if args.hmac_key else None,
        args.expect_digest,
        args.expect_head_hash,
    )
    for warning in warnings:
        print(f"WARNING: {warning}")
    if errors:
        for error in errors:
            print(f"FAIL: {error}")
        print(f"\nbundle NOT verified ({len(errors)} problem(s))")
        return 1
    print(
        f"OK: {len(bundle.get('records', []))} record(s) verified; digest {bundle['bundleDigest']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
