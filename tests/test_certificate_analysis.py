import hashlib
import json
import sys
from pathlib import Path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
from apk_inspector import _parse_single_x509_certificate, analyze_apk
from tests.build_cert_fixture import (
    OUTPUT_DUP_CERT_APK,
    OUTPUT_EXPECTED_META,
    OUTPUT_SIGNED_APK,
    build_cert_fixtures,
)
UNSIGNED_SAMPLE_APK = PROJECT_ROOT / "samples" / "apks" / "test_positive_fixture.apk"
REAL_SAMPLE_APK = PROJECT_ROOT / "samples" / "apks" / "HelloWorldSelfAware-1.1.0-android.apk"
DEVICE_ID_FIXTURE_APK = PROJECT_ROOT / "samples" / "apks" / "test_device_id_fixture.apk"
LOCATION_FULL_FIXTURE_APK = PROJECT_ROOT / "samples" / "apks" / "test_location_full_fixture.apk"
class _MinimalFallbackCert:
    def __init__(self, raw_bytes: bytes):
        self._raw = raw_bytes
    def dump(self) -> bytes:
        return self._raw
def _rules_by_id(report: dict) -> dict:
    return {r["rule_id"]: r for r in report["behaviour_detection"]["rules"]}
def run_all_certificate_tests() -> None:
    if not (OUTPUT_SIGNED_APK.is_file() and OUTPUT_DUP_CERT_APK.is_file() and OUTPUT_EXPECTED_META.is_file()):
        expected = build_cert_fixtures()
    else:
        expected = json.loads(OUTPUT_EXPECTED_META.read_text(encoding="utf-8"))
    # Tests 1, 2, 3, 9
    signed_report = analyze_apk(str(OUTPUT_SIGNED_APK))
    json.dumps(signed_report)
    cert_section = signed_report["certificates"]
    assert cert_section["signing_schemes"]["is_signed"] is True
    assert cert_section["signing_schemes"]["v1"] is True
    assert "v4" in cert_section["signing_schemes"]
    assert cert_section["certificate_count"] == 1
    assert len(cert_section["certificates"]) == 1
    cert = cert_section["certificates"][0]
    assert cert["sha256_fingerprint"] == expected["expected_sha256_fingerprint"]
    assert cert["sha256_fingerprint"] != signed_report["metadata"]["sha256"]
    assert expected["expected_common_name"] in cert["subject"]
    assert expected["expected_organization"] in cert["subject"]
    assert cert["is_self_issued"] is True
    assert cert["serial_number"] == expected["expected_serial_number"]
    assert cert["serial_number_hex"] == expected["expected_serial_number_hex"]
    assert cert["valid_from"] == expected["expected_valid_from"]
    assert cert["valid_until"] == expected["expected_valid_until"]
    assert cert["signature_algorithm"] == expected["expected_signature_algorithm"]
    assert cert["public_key_algorithm"] == expected["expected_public_key_algorithm"]
    assert cert["public_key_bits"] == expected["expected_public_key_bits"]
    print("[PASS] Tests 1, 2, 3, 9: Signed fixture fields, DER SHA-256 != APK SHA-256, JSON safe")
    # Test 4
    dup_report = analyze_apk(str(OUTPUT_DUP_CERT_APK))
    assert dup_report["certificates"]["certificate_count"] == 1
    print("[PASS] Test 4: Duplicate certificates deduplicated")
    # Test 5
    unsigned_report = analyze_apk(str(UNSIGNED_SAMPLE_APK))
    json.dumps(unsigned_report)
    u_cert = unsigned_report["certificates"]
    assert u_cert["signing_schemes"]["is_signed"] is False
    assert u_cert["signing_schemes"]["v1"] is False
    assert u_cert["signing_schemes"]["v2"] is False
    assert u_cert["signing_schemes"]["v3"] is False
    assert u_cert["certificate_count"] == 0
    assert u_cert["certificates"] == []
    print("[PASS] Test 5: Unsigned APK handled cleanly")
    # Test 6
    partial = _parse_single_x509_certificate(_MinimalFallbackCert(b"dummy-der-bytes"))
    assert partial["sha256_fingerprint"] == hashlib.sha256(b"dummy-der-bytes").hexdigest()
    assert partial["serial_number"] is None
    assert partial["valid_from"] is None
    assert partial["valid_until"] is None
    assert partial["signature_algorithm"] is None
    assert partial["public_key_algorithm"] is None
    assert partial["public_key_bits"] is None
    print("[PASS] Test 6: Missing optional fields handled safely")
    # Test 7: Real sample APK (v1 + v2 signed) + BD-001/BD-002 regression
    real_report = analyze_apk(str(REAL_SAMPLE_APK))
    json.dumps(real_report)
    r_cert = real_report["certificates"]
    assert r_cert["signing_schemes"]["is_signed"] is True
    assert r_cert["signing_schemes"]["v1"] is True
    assert r_cert["signing_schemes"]["v2"] is True
    assert r_cert["signing_schemes"]["v3"] is False
    assert r_cert["certificate_count"] >= 1
    r_rules = _rules_by_id(real_report)
    assert len(r_rules["BD-001"]["findings"]) == 1
    assert len(r_rules["BD-002"]["findings"]) == 0
    print("[PASS] Test 7: Real sample APK (v1+v2) & BD-001/BD-002 regression")
    # Test 8: Synthetic behaviour fixture regressions
    assert len(_rules_by_id(analyze_apk(str(DEVICE_ID_FIXTURE_APK)))["BD-001"]["findings"]) == 1
    assert len(_rules_by_id(analyze_apk(str(LOCATION_FULL_FIXTURE_APK)))["BD-002"]["findings"]) == 1
    print("[PASS] Test 8: Synthetic BD-001 & BD-002 fixture regressions passed")
    print("\nALL CERTIFICATE ANALYSIS TESTS PASSED!")
if __name__ == "__main__":
    run_all_certificate_tests()