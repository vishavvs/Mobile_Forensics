import hashlib
import json
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from asn1crypto import algos, cms, keys, x509

SOURCE_SAMPLE_APK = Path("samples/apks/HelloWorldSelfAware-1.1.0-android.apk")
OUTPUT_SIGNED_APK = Path("samples/apks/test_signed_cert_fixture.apk")
OUTPUT_DUP_CERT_APK = Path("samples/apks/test_duplicate_cert_fixture.apk")
OUTPUT_EXPECTED_META = Path("tests/expected_cert_fixture.json")

# Deterministic known test certificate parameters
TEST_COMMON_NAME = "CargoForensics Test Signer"
TEST_ORG_NAME = "CargoForensics Lab"
TEST_COUNTRY = "IN"
TEST_SERIAL_INT = 0x4A9F210C8B7E1001
TEST_VALID_FROM = datetime(2025, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
TEST_VALID_UNTIL = datetime(2035, 1, 1, 0, 0, 0, tzinfo=timezone.utc)


def build_test_x509_certificate() -> x509.Certificate:
    """
    Constructs a spec-compliant ASN.1 DER X.509 v3 self-issued certificate
    using asn1crypto (already bundled with Androguard 4.1.4).
    """
    distinguished_name = x509.Name.build(
        {
            "country_name": TEST_COUNTRY,
            "organization_name": TEST_ORG_NAME,
            "common_name": TEST_COMMON_NAME,
        }
    )

    validity = x509.Validity(
        {
            "not_before": x509.Time({"utc_time": TEST_VALID_FROM}),
            "not_after": x509.Time({"utc_time": TEST_VALID_UNTIL}),
        }
    )

    # Deterministic 2048-bit RSA public key (high bit set so bit_size == 2048)
    rsa_modulus_bytes = b"\x81" + (b"\x5A" * 254) + b"\x01"
    rsa_modulus_int = int.from_bytes(rsa_modulus_bytes, "big")
    subject_pki = keys.PublicKeyInfo(
        {
            "algorithm": keys.PublicKeyAlgorithm({"algorithm": "rsa"}),
            "public_key": keys.RSAPublicKey(
                {
                    "modulus": rsa_modulus_int,
                    "public_exponent": 65537,
                }
            ),
        }
    )

    sig_alg = x509.SignedDigestAlgorithm({"algorithm": "sha256_rsa"})

    tbs_certificate = x509.TbsCertificate(
        {
            "version": "v3",
            "serial_number": TEST_SERIAL_INT,
            "signature": sig_alg,
            "issuer": distinguished_name,
            "validity": validity,
            "subject": distinguished_name,
            "subject_public_key_info": subject_pki,
        }
    )

    deterministic_sig = (
        hashlib.sha256(b"CargoForensics-Test-Sig" + tbs_certificate.dump()).digest() * 8
    )

    return x509.Certificate(
        {
            "tbs_certificate": tbs_certificate,
            "signature_algorithm": sig_alg,
            "signature_value": deterministic_sig,
        }
    )


def build_test_x509_certificate_der() -> bytes:
    return build_test_x509_certificate().dump()


def wrap_cert_in_pkcs7_signed_data(cert_obj: x509.Certificate) -> bytes:
    """
    Wraps an X.509 Certificate inside a valid PKCS#7 / CMS ContentInfo
    (signedData OID 1.2.840.113549.1.7.2) matching Android META-INF/CERT.RSA.
    """
    content_info = cms.ContentInfo(
        {
            "content_type": "signed_data",
            "content": cms.SignedData(
                {
                    "version": "v1",
                    "digest_algorithms": [
                        algos.DigestAlgorithm({"algorithm": "sha256"})
                    ],
                    "encap_content_info": cms.ContentInfo(
                        {"content_type": "data"}
                    ),
                    "certificates": [cert_obj],
                    "signer_infos": [],
                }
            ),
        }
    )
    return content_info.dump()


def build_cert_fixtures() -> dict:
    if not SOURCE_SAMPLE_APK.is_file():
        raise FileNotFoundError(f"Source sample APK not found: {SOURCE_SAMPLE_APK}")

    cert_obj = build_test_x509_certificate()
    cert_der = cert_obj.dump()
    cert_sha256 = hashlib.sha256(cert_der).hexdigest()
    pkcs7_der = wrap_cert_in_pkcs7_signed_data(cert_obj)

    manifest_mf = (
        b"Manifest-Version: 1.0\r\n"
        b"Created-By: CargoForensics Test Fixture Builder\r\n\r\n"
    )
    cert_sf = (
        b"Signature-Version: 1.0\r\n"
        b"Created-By: CargoForensics Test Fixture Builder\r\n"
        b"SHA-256-Digest-Manifest: placeholder\r\n\r\n"
    )

    with zipfile.ZipFile(SOURCE_SAMPLE_APK, "r") as src_zip:
        base_entries = {
            name: src_zip.read(name)
            for name in src_zip.namelist()
            if not name.upper().startswith("META-INF/")
        }

    OUTPUT_SIGNED_APK.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(OUTPUT_SIGNED_APK, "w", compression=zipfile.ZIP_DEFLATED) as out_zip:
        for name, data in base_entries.items():
            out_zip.writestr(name, data)
        out_zip.writestr("META-INF/MANIFEST.MF", manifest_mf)
        out_zip.writestr("META-INF/CERT.SF", cert_sf)
        out_zip.writestr("META-INF/CERT.RSA", pkcs7_der)

    # Second fixture packaging the exact same certificate twice (CERT.RSA + ALT.RSA)
    with zipfile.ZipFile(OUTPUT_DUP_CERT_APK, "w", compression=zipfile.ZIP_DEFLATED) as dup_zip:
        for name, data in base_entries.items():
            dup_zip.writestr(name, data)
        dup_zip.writestr("META-INF/MANIFEST.MF", manifest_mf)
        dup_zip.writestr("META-INF/CERT.SF", cert_sf)
        dup_zip.writestr("META-INF/CERT.RSA", pkcs7_der)
        dup_zip.writestr("META-INF/ALT.SF", cert_sf)
        dup_zip.writestr("META-INF/ALT.RSA", pkcs7_der)

    expected = {
        "signed_apk": str(OUTPUT_SIGNED_APK),
        "duplicate_cert_apk": str(OUTPUT_DUP_CERT_APK),
        "expected_common_name": TEST_COMMON_NAME,
        "expected_organization": TEST_ORG_NAME,
        "expected_country": TEST_COUNTRY,
        "expected_serial_number": TEST_SERIAL_INT,
        "expected_serial_number_hex": format(TEST_SERIAL_INT, "x"),
        "expected_valid_from": TEST_VALID_FROM.isoformat(),
        "expected_valid_until": TEST_VALID_UNTIL.isoformat(),
        "expected_sha256_fingerprint": cert_sha256,
        "expected_signature_algorithm": "sha256_rsa",
        "expected_public_key_algorithm": "rsa",
        "expected_public_key_bits": 2048,
    }
    OUTPUT_EXPECTED_META.write_text(json.dumps(expected, indent=2), encoding="utf-8")
    return expected


if __name__ == "__main__":
    try:
        meta = build_cert_fixtures()
    except Exception as exc:
        print(f"[Error] Failed to build certificate fixtures: {exc}", file=sys.stderr)
        sys.exit(1)

    print(f"[OK] Generated signed fixture      : {OUTPUT_SIGNED_APK}")
    print(f"[OK] Generated duplicate-cert APK  : {OUTPUT_DUP_CERT_APK}")
    print(f"[OK] Expected Cert SHA-256         : {meta['expected_sha256_fingerprint']}")
    print(f"[OK] Expected Serial Number (hex)  : {meta['expected_serial_number_hex']}")