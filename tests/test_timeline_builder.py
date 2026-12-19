import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import backend.api as api_module  # noqa: E402
from backend.timeline_builder import build_timeline_from_bytes  # noqa: E402

DEMO_JSON = PROJECT_ROOT / "samples/timeline/synthetic_demo_events.json"
DEMO_CSV = PROJECT_ROOT / "samples/timeline/synthetic_demo_events.csv"
SAMPLE_APK = PROJECT_ROOT / "samples/apks/HelloWorldSelfAware-1.1.0-android.apk"


def run_timeline_tests() -> None:
    client = TestClient(api_module.app)

    # 1. Valid JSON input (via /api/timeline/demo and /api/timeline upload)
    demo_res = client.get("/api/timeline/demo")
    assert demo_res.status_code == 200
    demo_data = demo_res.json()
    json.dumps(demo_data)
    assert demo_data["data_classification"] == "SYNTHETIC / DEMONSTRATION DATA"
    assert demo_data["summary"]["total_records"] == 14
    assert demo_data["summary"]["chronological_count"] == 10
    assert demo_data["summary"]["undated_count"] == 4
    assert demo_data["summary"]["missing_timestamp_count"] == 2
    assert demo_data["summary"]["invalid_timestamp_count"] == 2

    with DEMO_JSON.open("rb") as f:
        json_up_res = client.post(
            "/api/timeline",
            files={"file": (DEMO_JSON.name, f, "application/json")},
        )
    assert json_up_res.status_code == 200
    assert json_up_res.json()["summary"] == demo_data["summary"]
    print("[PASS] 1. Valid JSON input (demo + upload)")

    # 2. Valid CSV input
    with DEMO_CSV.open("rb") as f:
        csv_res = client.post(
            "/api/timeline",
            files={"file": (DEMO_CSV.name, f, "text/csv")},
        )
    assert csv_res.status_code == 200
    csv_data = csv_res.json()
    assert csv_data["summary"]["total_records"] == 6
    assert csv_data["summary"]["chronological_count"] == 4
    assert csv_data["summary"]["undated_count"] == 2
    assert csv_data["summary"]["duplicate_group_count"] == 1
    assert csv_data["summary"]["duplicate_records_flagged"] == 1
    print("[PASS] 2. Valid CSV input")

    # 3. Chronological ordering
    chron_ts = [ev["timestamp"] for ev in demo_data["chronological_events"]]
    assert chron_ts == sorted(chron_ts)
    assert chron_ts[0] == "2026-12-18T08:30:00+00:00"
    assert chron_ts[-1] == "2026-12-18T09:25:00+00:00"
    print("[PASS] 3. Chronological ordering")

    # 4. Timezone normalization + original timestamp/timezone preservation
    by_orig = {ev["original_timestamp"]: ev for ev in demo_data["chronological_events"]}
    assert by_orig["2026-12-18T14:00:00+05:30"]["timestamp"] == "2026-12-18T08:30:00+00:00"
    assert by_orig["2026-12-18T14:00:00+05:30"]["timezone"] == "+05:30"
    assert by_orig["2026-12-18T03:50:00-05:00"]["timestamp"] == "2026-12-18T08:50:00+00:00"
    assert by_orig["2026-12-18T03:50:00-05:00"]["timezone"] == "-05:00"
    assert by_orig["2026-12-18T18:10:00+09:00"]["timestamp"] == "2026-12-18T09:10:00+00:00"
    assert by_orig["2026-12-18T14:45:00"]["timestamp"] == "2026-12-18T09:15:00+00:00"
    assert by_orig["2026-12-18T14:45:00"]["timezone"] == "+05:30"
    print("[PASS] 4. Timezone normalization & original value preservation")

    # 5 & 6. Missing and invalid timestamps kept separate (no invented values)
    undated = demo_data["undated_events"]
    assert all(ev["timestamp"] is None for ev in undated)
    statuses = {ev["timestamp_status"] for ev in undated}
    assert statuses == {"missing", "invalid"}
    invalid_origs = {ev["original_timestamp"] for ev in undated if ev["timestamp_status"] == "invalid"}
    assert "not-a-valid-timestamp" in invalid_origs
    assert "2026-12-18 15:30:00" in invalid_origs  # naive timestamp without TZ
    # Date-only string check
    date_only = build_timeline_from_bytes(
        json.dumps([
            {
                "timestamp": "2026-12-18",
                "event_type": "file_activity",
                "description": "Date-only test",
                "source_artifact": "test.json",
            }
        ]).encode("utf-8"),
        "date_only.json",
    )
    assert date_only["summary"]["chronological_count"] == 0
    assert date_only["summary"]["invalid_timestamp_count"] == 1
    assert date_only["undated_events"][0]["timestamp"] is None
    print("[PASS] 5 & 6. Missing, naive, date-only & invalid timestamps handled safely")

    # 7. Duplicate detection without silently deleting records or merging different times
    assert demo_data["summary"]["duplicate_group_count"] == 1
    assert demo_data["summary"]["duplicate_records_flagged"] == 1
    dup_grp = demo_data["duplicate_groups"][0]
    assert dup_grp["record_count"] == 2
    assert dup_grp["timestamp"] == "2026-12-18T09:00:00+00:00"
    same_sms_events = [
        ev for ev in demo_data["chronological_events"]
        if ev["description"] == "Fictional SMS received from +1-555-0101 (synthetic demo text)"
    ]
    assert len(same_sms_events) == 3  # All 3 preserved!
    non_dup_0902 = [ev for ev in same_sms_events if ev["timestamp"] == "2026-12-18T09:02:00+00:00"][0]
    assert non_dup_0902["is_duplicate"] is False
    print("[PASS] 7. Duplicate handling preserves all records & avoids false merges")

    # 8. Empty datasets (JSON array, JSON object, CSV header-only)
    for fname, body in [
        ("empty_list.json", b"[]"),
        ("empty_obj.json", b'{"events": []}'),
        ("empty.csv", b"timestamp,event_type,description,source_artifact\n"),
    ]:
        res = client.post(
            "/api/timeline",
            files={"file": (fname, body, "application/octet-stream")},
        )
        assert res.status_code == 200, f"{fname} failed: {res.text}"
        data = res.json()
        assert data["summary"]["total_records"] == 0
        assert data["chronological_events"] == []
        assert data["undated_events"] == []
        assert data["empty_dataset_note"] is not None
    print("[PASS] 8. Empty JSON & CSV datasets")

    # 9. Invalid file format, malformed content, empty upload, oversized upload
    bad_ext = client.post(
        "/api/timeline",
        files={"file": ("notes.txt", b"hello", "text/plain")},
    )
    assert bad_ext.status_code == 400

    bad_json = client.post(
        "/api/timeline",
        files={"file": ("broken.json", b"{not valid json", "application/json")},
    )
    assert bad_json.status_code == 400

    bad_csv = client.post(
        "/api/timeline",
        files={"file": ("bad.csv", b"col_a,col_b\n1,2\n", "text/csv")},
    )
    assert bad_csv.status_code == 400

    empty_bytes = client.post(
        "/api/timeline",
        files={"file": ("zero.json", b"", "application/json")},
    )
    assert empty_bytes.status_code == 400

    orig_limit = api_module.MAX_TIMELINE_UPLOAD_BYTES
    try:
        api_module.MAX_TIMELINE_UPLOAD_BYTES = 128
        oversized = client.post(
            "/api/timeline",
            files={"file": ("big.json", b"[" + b" " * 256 + b"]", "application/json")},
        )
        assert oversized.status_code == 413
    finally:
        api_module.MAX_TIMELINE_UPLOAD_BYTES = orig_limit
    print("[PASS] 9. Invalid formats, malformed payloads & oversized upload rejected")

    # 10. Existing APK analysis regression via API
    health_res = client.get("/api/health")
    assert health_res.status_code == 200
    with SAMPLE_APK.open("rb") as f:
        apk_res = client.post(
            "/api/analyze",
            files={"file": (SAMPLE_APK.name, f, "application/vnd.android.package-archive")},
        )
    assert apk_res.status_code == 200
    apk_body = apk_res.json()
    rules = {r["rule_id"]: r for r in apk_body["behaviour_detection"]["rules"]}
    assert len(rules["BD-001"]["findings"]) == 1
    assert len(rules["BD-002"]["findings"]) == 0
    assert apk_body["certificates"]["signing_schemes"]["v1"] is True
    assert apk_body["certificates"]["signing_schemes"]["v2"] is True
    assert "infrastructure_analysis" in apk_body
    print("[PASS] 10. Existing APK analysis API regression intact")


if __name__ == "__main__":
    run_timeline_tests()
    print("\n[ALL TIMELINE BUILDER & REGRESSION TESTS PASSED]")