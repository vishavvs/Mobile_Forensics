import json
import subprocess
import sys
from pathlib import Path

from androguard.core.apk import APK

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from apk_inspector import analyze_apk, analyze_c2_infrastructure  # noqa: E402
from tests.build_c2_fixture import OUTPUT_C2_APK, build_c2_fixture  # noqa: E402

POSITIVE_EXISTING_APK = PROJECT_ROOT / "samples/apks/test_positive_fixture.apk"
SAMPLE_REAL_APK = PROJECT_ROOT / "samples/apks/HelloWorldSelfAware-1.1.0-android.apk"


def _index_by_indicator(infra: dict) -> dict[str, dict]:
    return {item["indicator"]: item for item in infra["observed_indicators"]}


def _corr_by_indicator(infra: dict) -> dict[str, dict]:
    return {item["indicator"]: item for item in infra["correlated_static_evidence"]}


def _tier_map(infra: dict) -> dict[str, set[str]]:
    return {
        tier["tier_id"]: {entry["indicator"] for entry in tier["items"]}
        for tier in infra["investigative_hypothesis_tiers"]
    }


def run_c2_infrastructure_tests() -> None:
    build_c2_fixture()

    # 1. Full analyze_apk() + strict JSON serializability
    report = analyze_apk(str(OUTPUT_C2_APK))
    json_blob = json.dumps(report)
    assert "confirmed c2" not in json_blob.lower().replace("not confirmed c2", "").replace("confirms command-and-control", "").replace("no_c2_confirmation", "")
    infra = report["infrastructure_analysis"]
    by_ind = _index_by_indicator(infra)
    corr_map = _corr_by_indicator(infra)
    tiers = _tier_map(infra)

    # 2. HTTP/HTTPS, WS/WSS, FTP, TCP & explicit port extraction
    assert "http://203.0.113.10:8080/beacon" in by_ind
    assert by_ind["http://203.0.113.10:8080/beacon"]["indicator_type"] == "http_url"
    assert by_ind["http://203.0.113.10:8080/beacon"]["port"] == 8080
    assert by_ind["http://203.0.113.10:8080/beacon"]["is_non_standard_port"] is True

    assert "https://example.org/api" in by_ind
    assert by_ind["https://example.org/api"]["indicator_type"] == "https_url"
    assert "https://docs.example.net/guide" in by_ind

    assert "ws://198.51.100.20:9001/ws" in by_ind
    assert by_ind["ws://198.51.100.20:9001/ws"]["indicator_type"] == "ws_url"
    assert by_ind["ws://198.51.100.20:9001/ws"]["port"] == 9001

    assert "wss://stream.example.org/live" in by_ind
    assert by_ind["wss://stream.example.org/live"]["indicator_type"] == "wss_url"
    assert "wss://asset.example.org/socket" in by_ind

    assert "ftp://192.168.10.25:2121/drop" in by_ind
    assert by_ind["ftp://192.168.10.25:2121/drop"]["indicator_type"] == "ftp_url"
    assert "tcp://93.184.216.34:4444" in by_ind
    assert by_ind["tcp://93.184.216.34:4444"]["indicator_type"] == "tcp_endpoint"
    assert by_ind["tcp://93.184.216.34:4444"]["port"] == 4444
    print("[PASS] HTTP/HTTPS, WS/WSS, FTP, TCP & explicit port extraction")

    # 3. IP scope classification (all 6 required categories)
    assert by_ind["tcp://93.184.216.34:4444"]["ip_scope"] == "public"
    assert by_ind["ftp://192.168.10.25:2121/drop"]["ip_scope"] == "private"
    assert by_ind["http://127.0.0.1:8000/local"]["ip_scope"] == "loopback"
    assert by_ind["169.254.1.10"]["ip_scope"] == "link_local"
    assert by_ind["0.0.0.0"]["ip_scope"] == "unspecified"
    assert by_ind["http://203.0.113.10:8080/beacon"]["ip_scope"] == "reserved"
    assert by_ind["ws://198.51.100.20:9001/ws"]["ip_scope"] == "reserved"
    print("[PASS] IP scope classification (public, private, loopback, link_local, unspecified, reserved)")

    # 4. Source provenance across dex_string, resource, xml, asset, other
    assert any(s["source_type"] == "resource" for s in by_ind["https://res.example.org/config"]["sources"])
    assert any(s["source_type"] == "xml" and s["source_path"] == "AndroidManifest.xml" for s in by_ind["https://xml.example.org/manifest-link"]["sources"])
    assert any(s["source_type"] == "asset" and s["source_path"] == "assets/config.json" for s in by_ind["wss://asset.example.org/socket"]["sources"])
    assert any(s["source_type"] == "other" and s["source_path"] == "config.properties" for s in by_ind["https://other.example.org/fallback"]["sources"])
    print("[PASS] Source provenance (dex_string, resource, xml, asset, other)")

    # 5. Deduplication without loss of provenance
    dup_key = "https://shared.example.org/dup"
    dup_matches = [item for item in infra["observed_indicators"] if item["indicator"] == dup_key]
    assert len(dup_matches) == 1, f"Expected 1 deduplicated record, got {len(dup_matches)}"
    dup_source_types = {s["source_type"] for s in dup_matches[0]["sources"]}
    assert {"dex_string", "xml", "asset"}.issubset(dup_source_types), f"Missing provenance: {dup_source_types}"
    print("[PASS] Deduplication preserves all source references")

    # 6. Negative controls (version string, dotted UI label, XML schema namespace)
    for forbidden in (
        "1.2.3.4",
        "v1.2.3.4",
        "app.settings.title",
        "unrelated-local-caption",
        "http://schemas.android.com/apk/res/android",
        "schemas.android.com",
    ):
        assert forbidden not in by_ind, f"False positive extracted: {forbidden}"
    print("[PASS] Negative controls excluded")

    # 7. Method-level correlation + neutral hypothesis tiering
    beacon_corr = corr_map["http://203.0.113.10:8080/beacon"]
    assert beacon_corr["has_networking_api_colocation"] is True
    assert beacon_corr["has_behaviour_rule_overlap"] is True
    assert "android.permission.INTERNET" in beacon_corr["relevant_permissions"]
    assert beacon_corr["method_correlations"][0]["caller_method"] == "reportTelemetry()V"
    assert "http://203.0.113.10:8080/beacon" in tiers["tier_3_multi_indicator_review_candidate"]

    assert "https://example.org/api" in tiers["tier_2_method_network_api_colocation"]
    assert "https://docs.example.net/guide" in tiers["tier_1_standalone_indicator"]
    assert "http://127.0.0.1:8000/local" in tiers["tier_1_standalone_indicator"]
    assert "c2-check.example.com" in tiers["tier_1_standalone_indicator"]
    assert "NOT the remote endpoint TLS/SSL server certificate" in infra["apk_context"]["apk_certificate_context"]["role_note"]
    print("[PASS] Method-level correlation, certificate boundary & hypothesis tiering")

    # 8. Standalone analyze_c2_infrastructure(apk) call works directly
    standalone_infra = analyze_c2_infrastructure(APK(str(OUTPUT_C2_APK)))
    json.dumps(standalone_infra)
    assert standalone_infra["summary"]["total_observed_indicators"] == infra["summary"]["total_observed_indicators"]
    print("[PASS] Standalone analyze_c2_infrastructure(apk) verified")

    # 9. Reuse existing fixture: test_positive_fixture.apk (sendBeacon -> Tier 2, benignHelper excluded)
    pos_report = analyze_apk(str(POSITIVE_EXISTING_APK))
    json.dumps(pos_report)
    pos_infra = pos_report["infrastructure_analysis"]
    pos_tiers = _tier_map(pos_infra)
    assert "https://example.com/test" in pos_tiers["tier_2_method_network_api_colocation"]
    pos_callers = {
        mc["caller_method"]
        for c in pos_infra["correlated_static_evidence"]
        for mc in c["method_correlations"]
    }
    assert "sendBeacon()V" in pos_callers
    assert "benignHelper()V" not in pos_callers
    print("[PASS] Existing test_positive_fixture.apk correlation & negative control")

    # 10. Real sample APK regression (0 endpoints, BD-001 & v1+v2 certs intact)
    real_report = analyze_apk(str(SAMPLE_REAL_APK))
    json.dumps(real_report)
    assert real_report["infrastructure_analysis"]["summary"]["total_observed_indicators"] == 0
    real_rules = {r["rule_id"]: r for r in real_report["behaviour_detection"]["rules"]}
    assert len(real_rules["BD-001"]["findings"]) == 1
    assert len(real_rules["BD-002"]["findings"]) == 0
    assert real_report["certificates"]["signing_schemes"]["v1"] is True
    assert real_report["certificates"]["signing_schemes"]["v2"] is True
    print("[PASS] Real HelloWorldSelfAware APK regression intact")

    # 11. CLI regression check (all sections preserved + new C2 section printed)
    cli_proc = subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "apk_inspector.py"), str(OUTPUT_C2_APK)],
        capture_output=True,
        text=True,
        check=True,
    )
    cli_out = cli_proc.stdout
    for header in (
        "=== APK Inspection Report ===",
        "=== APK Signing & Certificate Analysis ===",
        "=== Rule-Based Behaviour Detection ===",
        "=== Statically Extracted Network Indicators ===",
        "=== C2 & Infrastructure Analysis (Static) ===",
    ):
        assert header in cli_out, f"Missing CLI section: {header}"
    print("[PASS] CLI report preserves existing sections and displays C2 analysis")


if __name__ == "__main__":
    run_c2_infrastructure_tests()
    print("\n[ALL C2 INFRASTRUCTURE TESTS PASSED]")