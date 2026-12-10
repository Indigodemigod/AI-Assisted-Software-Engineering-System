from __future__ import annotations

import copy
import importlib.util
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from fastapi.testclient import TestClient

MakeEvent = Callable[..., dict[str, Any]]
ADMIN_HEADERS = {"X-Admin-Token": "test-admin-token"}  # matches the `client` fixture's settings


def _load_verifier() -> ModuleType:
    path = Path(__file__).resolve().parents[2] / "scripts" / "verify_bundle.py"
    spec = importlib.util.spec_from_file_location("verify_bundle", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


verifier = _load_verifier()


@pytest.fixture
def populated(client: TestClient, make_event: MakeEvent) -> TestClient:
    # acct-A is interleaved with other resources so the export has gaps in sequence numbers
    for i in range(1, 8):
        resource = "acct-A" if i in (1, 3, 4, 7) else f"acct-{i}"
        client.post(
            "/audit/events",
            json=make_event(
                resourceId=resource, actorId=f"user-{i % 2}", payload={"n": i, "pii": "x"}
            ),
        )
    return client


def _export(client: TestClient, **params: str) -> dict[str, Any]:
    r = client.get("/audit/export", params=params)
    assert r.status_code == 200
    body: dict[str, Any] = r.json()
    return body


def test_export_contains_only_matching_records_with_chain_metadata(populated: TestClient) -> None:
    bundle = _export(populated, resourceId="acct-A")
    assert [r["sequence"] for r in bundle["records"]] == [1, 3, 4, 7]
    assert bundle["spec"]["algorithm"] == "SHA-256"
    assert bundle["spec"]["genesisHash"] == "0" * 64
    assert bundle["chainHead"]["sequence"] == 7
    first = bundle["records"][0]
    assert {"hash", "prevHash", "payloadCommitments", "payloadSalts"} <= first.keys()
    # content-free stubs bridge the gaps (sequences 2, 5, 6)
    assert [s["sequence"] for s in bundle["links"]] == [2, 5, 6]
    assert all(set(s) == {"sequence", "hash", "prevHash"} for s in bundle["links"])


def test_export_by_actor(populated: TestClient) -> None:
    bundle = _export(populated, actorId="user-1")
    assert {r["actorId"] for r in bundle["records"]} == {"user-1"}


def test_export_requires_a_filter(populated: TestClient) -> None:
    assert populated.get("/audit/export").status_code == 422


def test_a_valid_bundle_verifies_offline(populated: TestClient) -> None:
    errors, warnings = verifier.verify_bundle(_export(populated, resourceId="acct-A"))
    assert errors == []
    assert warnings == []


def test_bundle_without_links_still_verifies_each_record(populated: TestClient) -> None:
    bundle = _export(populated, resourceId="acct-A", includeLinks="false")
    errors, warnings = verifier.verify_bundle(bundle)
    assert errors == []
    assert any("continuity not checked" in w for w in warnings)  # honest about what is unproven


def _tampered(bundle: dict[str, Any], mutate: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
    copied = copy.deepcopy(bundle)
    mutate(copied)
    return copied


def test_edited_value_in_bundle_is_detected(populated: TestClient) -> None:
    bundle = _export(populated, resourceId="acct-A")
    bad = _tampered(bundle, lambda b: b["records"][1]["payload"].update(n=999))
    errors, _ = verifier.verify_bundle(bad)
    assert any("commitment" in e for e in errors)
    assert any("bundleDigest" in e for e in errors)


def test_edited_metadata_in_bundle_is_detected(populated: TestClient) -> None:
    bundle = _export(populated, resourceId="acct-A")
    bad = _tampered(bundle, lambda b: b["records"][1].update(actorId="mallory"))
    errors, _ = verifier.verify_bundle(bad)
    assert any("hash does not match its content" in e for e in errors)


def test_attacker_who_fixes_digest_and_record_hash_is_still_caught_by_the_link(
    populated: TestClient,
) -> None:
    """Even a forger who recomputes one record hash and the digest breaks the chain link."""
    import hashlib

    bundle = _export(populated, resourceId="acct-A")
    forged = copy.deepcopy(bundle)
    rec = forged["records"][1]  # sequence 3
    rec["actorId"] = "mallory"
    rec["hash"] = verifier.record_hash(rec, forged["spec"]["hashedFields"], None)
    body = {k: v for k, v in forged.items() if k != "bundleDigest"}
    forged["bundleDigest"] = hashlib.sha256(verifier.canonical_json(body)).hexdigest()

    errors, _ = verifier.verify_bundle(forged)
    assert any("chain link broken at sequence 4" in e for e in errors)


def test_removed_link_stub_is_reported_as_unproven(populated: TestClient) -> None:
    bundle = _export(populated, resourceId="acct-A")
    bad = _tampered(bundle, lambda b: b["links"].pop(0))
    _, warnings = verifier.verify_bundle(bad)
    assert any("sequence 2" in w for w in warnings)


def test_expected_head_hash_anchors_the_bundle(populated: TestClient) -> None:
    bundle = _export(populated, resourceId="acct-A")
    trusted = populated.get("/audit/verify").json()["headHash"]
    assert verifier.verify_bundle(bundle, expect_head_hash=trusted)[0] == []
    assert verifier.verify_bundle(bundle, expect_head_hash="0" * 64)[0] != []


def test_redacted_values_stay_redacted_and_bundle_still_verifies(populated: TestClient) -> None:
    populated.post(
        "/audit/redactions",
        json={"sequence": 3, "fields": ["pii"], "reason": "r", "actorId": "dpo"},
        headers=ADMIN_HEADERS,
    )
    bundle = _export(populated, resourceId="acct-A")
    record3 = next(r for r in bundle["records"] if r["sequence"] == 3)
    assert "pii" not in record3["payload"]
    assert "pii" not in record3["payloadSalts"]
    assert "pii" in record3["payloadCommitments"]  # commitment kept, so the hash still verifies
    assert verifier.verify_bundle(bundle) == ([], [])


def test_export_includes_archived_records(populated: TestClient) -> None:
    populated.post("/audit/retention/archive", json={"retentionDays": 0}, headers=ADMIN_HEADERS)
    bundle = _export(populated, resourceId="acct-A")
    assert [r["sequence"] for r in bundle["records"]] == [1, 3, 4, 7]
    assert verifier.verify_bundle(bundle) == ([], [])


def test_hmac_bundle_needs_the_key_to_check_record_hashes(
    db_path: str, make_event: MakeEvent
) -> None:
    from auditlog.config.settings import Settings
    from auditlog.main import create_app

    c = TestClient(create_app(Settings(db_path=db_path, hmac_key=b"k")))
    for _ in range(2):
        c.post("/audit/events", json=make_event())
    bundle = _export(c, resourceId="acct-1")
    assert bundle["spec"]["hmacProtected"] is True

    errors, warnings = verifier.verify_bundle(bundle)  # no key
    assert errors == [] and any("HMAC" in w for w in warnings)
    assert verifier.verify_bundle(bundle, hmac_key=b"k") == ([], [])
    assert verifier.verify_bundle(bundle, hmac_key=b"wrong")[0] != []
