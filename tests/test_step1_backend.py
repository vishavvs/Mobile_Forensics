import json
import sys
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import backend.api as api_module  # noqa: E402
from apk_inspector import analyze_apk  # noqa: E402

SAMPLE_APK = PROJECT_ROOT / "samples/apks/HelloWorldSelfAware-1.1.0-android.apk"
DEVICE_ID_APK = PROJECT_ROOT / "samples/apks/test_device_id_fixture.apk"
LOC_API_ONLY_APK = PROJECT_ROOT / "samples/apks/test_location_api_only_fixture.apk"
LOC_PERM_ONLY_APK = PROJECT_ROOT / "samples/apks/test_location_permission_only_fixture.apk"
LOC_FULL_APK = PROJECT_ROOT / "samples/apks/test_location_full_fixture.apk"


def _list_cargoforensics_temp_files() -> set[str]:
    temp_dir = Path(tempfile.gettempdir())
    return {p.name for p in temp_dir.glob(f"{api_module.TEMP_FILE_PREFIX}*.apk")}


def test_programmatic_engine_and_rules() -> None:
    # 1. Real sample APK -> BD-001 positive, BD-002 = 0 findings, JSON-serializable
    report = analyze_apk(str(SAMPLE_APK))
    json.dumps(report)  # Verify strict JSON serializability

    assert report["metadata"]["package_name"] == "com.appliberated.helloworldselfaware"
    rules_by_id = {r["rule_id"]: r for r in report["behaviour_detection"]["rules"]}
    assert len(rules_by_id["BD-001"]["findings"]) == 1
    assert len(rules_by_id["BD-002"]["findings"]) == 0

    # 2. BD-001 controlled fixture
    dev_report = analyze_apk(str(DEVICE_ID_APK))
    dev_rules = {r["rule_id"]: r for r in dev_report["behaviour_detection"]["rules"]}
    assert len(dev_rules["BD-001"]["findings"]) == 1
    assert dev_rules["BD-001"]["findings"][0]["caller_method"] == "readDeviceIdentifiers()V"

    # 3. BD-002 controlled fixtures (API-only, Permission-only, Full)
    for apk_path, expected_prefix in [
        (LOC_API_ONLY_APK, "API reference only"),
        (LOC_PERM_ONLY_APK, "Permission only"),
        (LOC_FULL_APK, "Permission + API reference"),
    ]:
        loc_report = analyze_apk(str(apk_path))
        loc_rules = {r["rule_id"]: r for r in loc_report["behaviour_detection"]["rules"]}
        findings = loc_rules["BD-002"]["findings"]
        assert len(findings) == 1
        assert findings[0]["evidence_level"].startswith(expected_prefix)

    print("[PASS] Programmatic engine + BD-001 + BD-002 checks")


def test_api_endpoints_and_cleanup() -> None:
    client = TestClient(api_module.app)
    before_temps = _list_cargoforensics_temp_files()

    # 1. Health check
    health_res = client.get("/api/health")
    assert health_res.status_code == 200
    assert health_res.json()["status"] == "ok"

    # 2. Valid APK upload
    with SAMPLE_APK.open("rb") as f:
        valid_res = client.post(
            "/api/analyze",
            files={"file": ("HelloWorldSelfAware-1.1.0-android.apk", f, "application/vnd.android.package-archive")},
        )
    assert valid_res.status_code == 200
    body = valid_res.json()
    assert body["metadata"]["file_name"] == "HelloWorldSelfAware-1.1.0-android.apk"
    assert body["metadata"]["sha256"] == "009b467109c4d48d4b00610b06f37f3a77eed75178fbaae344a111acc848cc41"
    assert _list_cargoforensics_temp_files() == before_temps
    print("[PASS] API valid APK upload + temp cleanup")

    # 3. Invalid extension (.txt)
    bad_ext_res = client.post(
        "/api/analyze",
        files={"file": ("notes.txt", b"hello world", "text/plain")},
    )
    assert bad_ext_res.status_code == 400
    assert _list_cargoforensics_temp_files() == before_temps
    print("[PASS] API invalid extension rejected (400)")

    # 4. Invalid file content disguised as .apk (non-ZIP bytes)
    bad_magic_res = client.post(
        "/api/analyze",
        files={"file": ("fake.apk", b"not-a-real-zip-archive", "application/octet-stream")},
    )
    assert bad_magic_res.status_code == 400
    assert _list_cargoforensics_temp_files() == before_temps
    print("[PASS] API fake .apk rejected (400) + temp cleanup")

    # 5. Oversized upload (temporarily lower limit to 1024 bytes for fast test)
    original_limit = api_module.MAX_UPLOAD_SIZE_BYTES
    try:
        api_module.MAX_UPLOAD_SIZE_BYTES = 1024
        oversized_payload = b"PK\x03\x04" + (b"A" * 2048)
        big_res = client.post(
            "/api/analyze",
            files={"file": ("oversized.apk", oversized_payload, "application/vnd.android.package-archive")},
        )
        assert big_res.status_code == 413
    finally:
        api_module.MAX_UPLOAD_SIZE_BYTES = original_limit

    assert _list_cargoforensics_temp_files() == before_temps
    print("[PASS] API oversized upload rejected (413) + temp cleanup")


if __name__ == "__main__":
    test_programmatic_engine_and_rules()
    test_api_endpoints_and_cleanup()
    print("\n[ALL STEP 1 BACKEND TESTS PASSED]")