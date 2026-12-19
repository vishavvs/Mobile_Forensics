import hashlib
from datetime import timezone
import ipaddress
from urllib.parse import parse_qsl, urlsplit
import ipaddress
import re
import sys
from pathlib import Path
from urllib.parse import urlparse
from androguard.core.apk import APK

try:
    from androguard.core.dex import DEX
except ImportError:
    DEX = None

try:
    from androguard.core.axml import AXMLPrinter
except ImportError:
    AXMLPrinter = None

# Suppress verbose debug logs emitted by Androguard 4.x
try:
    from loguru import logger
    logger.remove()
except ImportError:
    pass

DEFAULT_APK_PATH = "samples/apks/HelloWorldSelfAware-1.1.0-android.apk"
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

URL_PATTERN = re.compile(r"https?://[^\s\"'<>\]\)\\`]+", re.IGNORECASE)
DOMAIN_PATTERN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,24})\b"
)
ASCII_STRING_PATTERN = re.compile(rb"[\x20-\x7e]{6,}")

COMMON_TLDS = {
    "com", "net", "org", "io", "co", "in", "gov", "edu", "info", "biz",
    "xyz", "top", "me", "app", "dev", "tech", "online", "site", "club",
    "live", "cloud", "ai", "pro", "store", "shop", "ru", "cn", "tk", "pw",
    "cc", "tv", "us", "uk", "de", "fr", "jp", "au", "ca", "br", "onion",
}

IGNORED_DOMAIN_PREFIXES = (
    "android.",
    "androidx.",
    "com.android.",
    "java.",
    "javax.",
    "kotlin.",
    "kotlinx.",
    "dalvik.",
    "org.w3c.",
    "org.xml.",
    "org.json.",
    "org.apache.",
)

IGNORED_XML_NAMESPACE_PREFIXES = (
    "http://schemas.android.com/",
    "https://schemas.android.com/",
    "http://www.w3.org/2000/xmlns/",
    "http://www.w3.org/2001/xmlschema",
    "http://www.w3.org/1999/xhtml",
    "http://xmlpull.org/v1/doc/",
)

IGNORED_STANDALONE_DOMAINS = {
    "schemas.android.com",
    "xmlpull.org",
}

TEXT_ASSET_EXTENSIONS = {
    ".xml", ".json", ".js", ".html", ".htm", ".txt",
    ".properties", ".cfg", ".conf", ".ini", ".yml", ".yaml", ".url",
}

COMPONENT_SPECS = [
    ("activity", "Activities", "get_activities"),
    ("service", "Services", "get_services"),
    ("receiver", "Broadcast Receivers", "get_receivers"),
    ("provider", "Content Providers", "get_providers"),
]

STANDARD_INVOKE_OPCODES = {
    "invoke-virtual",
    "invoke-super",
    "invoke-direct",
    "invoke-static",
    "invoke-interface",
    "invoke-virtual/range",
    "invoke-super/range",
    "invoke-direct/range",
    "invoke-static/range",
    "invoke-interface/range",
    "invoke-polymorphic",
    "invoke-polymorphic/range",
}

CONST_STRING_OPCODES = {
    "const-string",
    "const-string/jumbo",
}

FIELD_READ_OPCODES = {
    "sget",
    "sget-wide",
    "sget-object",
    "sget-boolean",
    "sget-byte",
    "sget-char",
    "sget-short",
    "iget",
    "iget-wide",
    "iget-object",
    "iget-boolean",
    "iget-byte",
    "iget-char",
    "iget-short",
}

ANDROID_FRAMEWORK_PREFIXES = (
    "android.",
    "com.android.internal.",
)

JAVA_NETWORKING_PREFIXES = (
    "java.net.",
    "javax.net.",
)

SYSTEM_RUNTIME_PREFIXES = (
    "dalvik.system.",
    "java.lang.reflect.",
    "javax.crypto.",
)

SYSTEM_RUNTIME_CLASSES = {
    "java.lang.Runtime",
    "java.lang.ProcessBuilder",
}

DALVIK_PRIMITIVE_TYPES = {
    "V": "void",
    "Z": "boolean",
    "B": "byte",
    "S": "short",
    "C": "char",
    "I": "int",
    "J": "long",
    "F": "float",
    "D": "double",
}

# ==============================================================================
# Rule-Based Behaviour Detection Definitions (Isolated Policy Layer)
# ==============================================================================

DEVICE_ID_STRING_INDICATORS = {
    "android_id",
    "ro.serialno",
    "ro.boot.serialno",
    "device_id",
    "deviceid",
    "imei",
    "meid",
    "imsi",
    "iccid",
    "advertising_id",
    "mac_address",
}

DEVICE_ID_API_INDICATORS = {
    ("android.provider.Settings$Secure", "getString"),
    ("android.provider.Settings$System", "getString"),
    ("android.os.Build", "getSerial"),
    ("android.telephony.TelephonyManager", "getDeviceId"),
    ("android.telephony.TelephonyManager", "getImei"),
    ("android.telephony.TelephonyManager", "getMeid"),
    ("android.telephony.TelephonyManager", "getSubscriberId"),
    ("android.telephony.TelephonyManager", "getSimSerialNumber"),
    ("android.telephony.TelephonyManager", "getLine1Number"),
    ("android.telephony.TelephonyManager", "getNai"),
    ("android.net.wifi.WifiInfo", "getMacAddress"),
    ("java.net.NetworkInterface", "getHardwareAddress"),
    ("com.google.android.gms.ads.identifier.AdvertisingIdClient$Info", "getId"),
    ("android.media.MediaDrm", "getPropertyByteArray"),
}

DEVICE_ID_FIELD_INDICATORS = {
    ("android.os.Build", "SERIAL"),
    ("android.provider.Settings$Secure", "ANDROID_ID"),
    ("android.os.Build", "FINGERPRINT"),
    ("android.os.Build", "ID"),
}

LOCATION_PERMISSION_INDICATORS = {
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
}

LOCATION_API_INDICATORS = {
    ("android.location.LocationManager", "getLastKnownLocation"),
    ("android.location.LocationManager", "requestLocationUpdates"),
    ("android.location.LocationManager", "requestSingleUpdate"),
    ("android.location.LocationManager", "getCurrentLocation"),
    ("com.google.android.gms.location.FusedLocationProviderClient", "getLastLocation"),
    ("com.google.android.gms.location.FusedLocationProviderClient", "requestLocationUpdates"),
    ("com.google.android.gms.location.FusedLocationProviderClient", "getCurrentLocation"),
}


def calculate_sha256(file_path: Path, chunk_size: int = 65536) -> str:
    sha256_hash = hashlib.sha256()
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(chunk_size), b""):
            sha256_hash.update(chunk)
    return sha256_hash.hexdigest()


def _get_android_attr(element, attr_name: str) -> str | None:
    if element is None:
        return None
    direct = element.get(f"{ANDROID_NS}{attr_name}")
    if direct is not None:
        return direct
    prefixed = element.get(f"android:{attr_name}")
    if prefixed is not None:
        return prefixed
    suffix = f"}}{attr_name}"
    for key, value in element.attrib.items():
        if key.endswith(suffix):
            return value
    return None


def _resolve_component_name(raw_name: str, package_name: str) -> str:
    name = raw_name.strip()
    if not name or not package_name or package_name == "N/A":
        return name
    if name.startswith("."):
        return f"{package_name}{name}"
    if "." not in name:
        return f"{package_name}.{name}"
    return name


def _parse_bool_attribute(raw_val: str | None) -> bool | None:
    if raw_val is None:
        return None
    normalized = raw_val.strip().lower()
    if normalized in {"true", "1", "-1"}:
        return True
    if normalized in {"false", "0"}:
        return False
    return None


def _parse_target_sdk(apk: APK) -> int | None:
    try:
        raw_sdk = apk.get_target_sdk_version()
        if raw_sdk is not None:
            return int(str(raw_sdk).strip())
    except (ValueError, TypeError, Exception):
        pass
    return None


def _determine_exported_status(
    component_type: str,
    declared_raw: str | None,
    has_intent_filters: bool,
    target_sdk: int | None,
    manifest_xml_available: bool,
) -> str:
    if declared_raw is not None:
        parsed_bool = _parse_bool_attribute(declared_raw)
        if parsed_bool is True:
            return "true (declared)"
        if parsed_bool is False:
            return "false (declared)"
        return f"unknown (declared value: {declared_raw})"

    if not manifest_xml_available:
        return "unknown (manifest XML unavailable)"

    if component_type in {"activity", "service", "receiver"}:
        if has_intent_filters:
            if target_sdk is not None and target_sdk < 31:
                return "true (inferred: has intent-filter and targetSdk < 31)"
            if target_sdk is not None and target_sdk >= 31:
                return "not declared (has intent-filter; explicit attribute required on targetSdk >= 31)"
            return "not declared (has intent-filter; inferred true if targetSdk < 31)"
        return "false (inferred: no intent-filter declared)"

    if component_type == "provider":
        if target_sdk is not None:
            if target_sdk >= 17:
                return "false (inferred: default when targetSdk >= 17)"
            return "true (inferred: default when targetSdk < 17)"
        return "not declared (inferred false when targetSdk >= 17)"

    return "not declared"


def _extract_xml_intent_filters(component_element) -> list[dict[str, list[str]]]:
    filters: list[dict[str, list[str]]] = []
    for child in component_element:
        tag = child.tag.split("}")[-1] if isinstance(child.tag, str) else ""
        if tag != "intent-filter":
            continue

        actions: list[str] = []
        categories: list[str] = []
        data_entries: list[str] = []

        for sub in child:
            sub_tag = sub.tag.split("}")[-1] if isinstance(sub.tag, str) else ""
            if sub_tag == "action":
                action_name = _get_android_attr(sub, "name")
                if action_name:
                    actions.append(action_name)
            elif sub_tag == "category":
                cat_name = _get_android_attr(sub, "name")
                if cat_name:
                    categories.append(cat_name)
            elif sub_tag == "data":
                attrs = []
                for key, val in sub.attrib.items():
                    clean_key = key.split("}")[-1]
                    attrs.append(f"{clean_key}={val}")
                if attrs:
                    data_entries.append(", ".join(attrs))

        filters.append({
            "actions": actions,
            "categories": categories,
            "data": data_entries,
        })
    return filters


def _extract_fallback_intent_filters(
    apk: APK, component_type: str, component_name: str
) -> list[dict[str, list[str]]]:
    try:
        raw_filters = apk.get_intent_filters(component_type, component_name)
    except Exception:
        return []

    if not raw_filters or not isinstance(raw_filters, dict):
        return []

    actions = [str(a) for a in raw_filters.get("action", []) if a]
    categories = [str(c) for c in raw_filters.get("category", []) if c]
    data_entries: list[str] = []
    for item in raw_filters.get("data", []):
        if isinstance(item, dict):
            pairs = [f"{k}={v}" for k, v in item.items() if v]
            if pairs:
                data_entries.append(", ".join(pairs))
        elif item:
            data_entries.append(str(item))

    if not (actions or categories or data_entries):
        return []

    return [{
        "actions": actions,
        "categories": categories,
        "data": data_entries,
    }]


def extract_manifest_components(apk: APK, package_name: str) -> dict:
    target_sdk = _parse_target_sdk(apk)
    manifest_xml = None
    try:
        manifest_xml = apk.get_android_manifest_xml()
    except Exception:
        manifest_xml = None

    manifest_xml_available = manifest_xml is not None
    xml_components: dict[str, dict[str, dict]] = {
        "activity": {},
        "service": {},
        "receiver": {},
        "provider": {},
    }

    if manifest_xml is not None:
        try:
            app_elem = None
            for child in manifest_xml:
                tag = child.tag.split("}")[-1] if isinstance(child.tag, str) else ""
                if tag == "application":
                    app_elem = child
                    break

            if app_elem is not None:
                for elem in app_elem:
                    tag = elem.tag.split("}")[-1] if isinstance(elem.tag, str) else ""
                    if tag not in xml_components:
                        continue
                    raw_name = _get_android_attr(elem, "name")
                    if not raw_name:
                        continue
                    resolved_name = _resolve_component_name(raw_name, package_name)
                    xml_components[tag][resolved_name] = {
                        "declared_exported": _get_android_attr(elem, "exported"),
                        "intent_filters": _extract_xml_intent_filters(elem),
                    }
        except Exception:
            pass

    results: dict[str, list[dict]] = {}
    for comp_type, _, getter_name in COMPONENT_SPECS:
        try:
            getter = getattr(apk, getter_name, None)
            api_names = getter() if callable(getter) else []
            api_names = api_names or []
        except Exception:
            api_names = []

        ordered_names: list[str] = []
        seen: set[str] = set()
        for name in api_names:
            if isinstance(name, str) and name and name not in seen:
                seen.add(name)
                ordered_names.append(name)
        for name in xml_components[comp_type]:
            if name not in seen:
                seen.add(name)
                ordered_names.append(name)

        entries: list[dict] = []
        for comp_name in ordered_names:
            xml_info = xml_components[comp_type].get(comp_name)
            if xml_info is not None:
                declared_exported = xml_info["declared_exported"]
                intent_filters = xml_info["intent_filters"]
            else:
                declared_exported = None
                intent_filters = _extract_fallback_intent_filters(apk, comp_type, comp_name)

            exported_status = _determine_exported_status(
                component_type=comp_type,
                declared_raw=declared_exported,
                has_intent_filters=bool(intent_filters),
                target_sdk=target_sdk,
                manifest_xml_available=manifest_xml_available,
            )

            entries.append({
                "name": comp_name,
                "exported": exported_status,
                "intent_filters": intent_filters,
            })

        results[comp_type] = entries

    return {
        "target_sdk": target_sdk,
        "components": results,
    }


def _format_dalvik_class_name(raw_name: str) -> str:
    name = raw_name.strip()
    if name.startswith("L") and name.endswith(";") and len(name) > 2:
        return name[1:-1].replace("/", ".")
    return name


def _format_dalvik_type_name(raw_type: str) -> str:
    desc = raw_type.strip()
    array_dims = 0
    while desc.startswith("["):
        array_dims += 1
        desc = desc[1:]

    if desc in DALVIK_PRIMITIVE_TYPES:
        base = DALVIK_PRIMITIVE_TYPES[desc]
    elif desc.startswith("L") and desc.endswith(";") and len(desc) > 2:
        base = desc[1:-1].replace("/", ".")
    else:
        base = desc

    return f"{base}{'[]' * array_dims}"


def _collect_dex_blobs(apk: APK) -> tuple[list[tuple[str, bytes | None, str | None]], str | None]:
    dex_names: list[str] = []
    try:
        if hasattr(apk, "get_dex_names") and callable(apk.get_dex_names):
            dex_names = list(apk.get_dex_names() or [])
    except Exception:
        dex_names = []

    if not dex_names:
        try:
            dex_names = sorted(
                f for f in (apk.get_files() or [])
                if isinstance(f, str) and f.lower().endswith(".dex")
            )
        except Exception:
            dex_names = []

    dex_blobs: list[tuple[str, bytes | None, str | None]] = []
    if dex_names:
        for dex_name in dex_names:
            try:
                raw_bytes = apk.get_file(dex_name)
                if not raw_bytes:
                    dex_blobs.append((dex_name, None, "Empty DEX file"))
                else:
                    dex_blobs.append((dex_name, raw_bytes, None))
            except Exception as exc:
                dex_blobs.append((dex_name, None, f"Failed to read DEX entry: {exc}"))
        return dex_blobs, None

    try:
        for idx, raw_bytes in enumerate(apk.get_all_dex(), start=1):
            dex_blobs.append((f"classes{'' if idx == 1 else idx}.dex", raw_bytes, None))
        return dex_blobs, None
    except Exception as exc:
        return [], f"Unable to enumerate DEX files: {exc}"


def extract_dex_inventory(apk: APK) -> dict:
    dex_blobs, enum_error = _collect_dex_blobs(apk)
    if enum_error:
        return {
            "total_dex_files": 0,
            "total_classes": 0,
            "total_methods": 0,
            "dex_files": [],
            "error": enum_error,
        }

    dex_entries: list[dict] = []
    total_classes = 0
    total_methods = 0

    for dex_name, raw_bytes, read_error in dex_blobs:
        if read_error or raw_bytes is None:
            dex_entries.append({
                "name": dex_name,
                "classes": [],
                "class_count": 0,
                "method_count": 0,
                "error": read_error or "Missing DEX bytes",
            })
            continue

        if DEX is None:
            dex_entries.append({
                "name": dex_name,
                "classes": [],
                "class_count": 0,
                "method_count": 0,
                "error": "Androguard DEX parser unavailable",
            })
            continue

        try:
            dex = DEX(raw_bytes)
            raw_classes = dex.get_classes() or []
        except Exception as exc:
            dex_entries.append({
                "name": dex_name,
                "classes": [],
                "class_count": 0,
                "method_count": 0,
                "error": f"Failed to parse DEX bytecode: {exc}",
            })
            continue

        class_entries: list[dict] = []
        dex_method_count = 0

        for cls in raw_classes:
            try:
                raw_cls_name = cls.get_name() or ""
            except Exception:
                raw_cls_name = ""

            formatted_cls_name = (
                _format_dalvik_class_name(raw_cls_name) if raw_cls_name else "<unnamed_class>"
            )

            method_signatures: list[str] = []
            try:
                raw_methods = cls.get_methods() or []
            except Exception:
                raw_methods = []

            for method in raw_methods:
                try:
                    m_name = method.get_name() or "<unnamed_method>"
                except Exception:
                    m_name = "<unnamed_method>"

                try:
                    m_desc = method.get_descriptor() or ""
                except Exception:
                    m_desc = ""

                method_signatures.append(f"{m_name}{m_desc}" if m_desc else m_name)

            dex_method_count += len(method_signatures)
            class_entries.append({
                "name": formatted_cls_name,
                "methods": method_signatures,
            })

        total_classes += len(class_entries)
        total_methods += dex_method_count

        dex_entries.append({
            "name": dex_name,
            "classes": class_entries,
            "class_count": len(class_entries),
            "method_count": dex_method_count,
            "error": None,
        })

    return {
        "total_dex_files": len(dex_entries),
        "total_classes": total_classes,
        "total_methods": total_methods,
        "dex_files": dex_entries,
        "error": None,
    }


def _split_method_reference(raw_ref: str) -> tuple[str, str, str] | None:
    if "->" not in raw_ref:
        return None
    raw_cls, rest = raw_ref.split("->", 1)
    if "(" in rest:
        paren_idx = rest.index("(")
        method_name = rest[:paren_idx]
        descriptor = rest[paren_idx:]
    else:
        method_name = rest
        descriptor = ""
    if not raw_cls or not method_name:
        return None
    return _format_dalvik_class_name(raw_cls), method_name, descriptor


def _resolve_invoked_method(inst, dex) -> tuple[str, str, str] | None:
    # 1. Primary Androguard 4.x instruction resolution
    try:
        if hasattr(inst, "get_translated_kind") and callable(inst.get_translated_kind):
            translated = inst.get_translated_kind()
            if isinstance(translated, str):
                parsed = _split_method_reference(translated)
                if parsed is not None:
                    return parsed
    except Exception:
        pass

    # 2. Fallback via method table index (BBBB) on ClassManager / DEX
    method_idx = getattr(inst, "BBBB", None)
    if isinstance(method_idx, int):
        cm = getattr(inst, "cm", None)
        if cm is not None and hasattr(cm, "get_method_ref") and callable(cm.get_method_ref):
            try:
                m_ref = cm.get_method_ref(method_idx)
                if m_ref is not None:
                    raw_cls = m_ref.get_class_name() or ""
                    method_name = m_ref.get_name() or ""
                    descriptor = m_ref.get_descriptor() or ""
                    if raw_cls and method_name:
                        return _format_dalvik_class_name(raw_cls), method_name, descriptor
            except Exception:
                pass

        if dex is not None and hasattr(dex, "get_cm_method") and callable(dex.get_cm_method):
            try:
                cm_method = dex.get_cm_method(method_idx)
                if isinstance(cm_method, (list, tuple)) and len(cm_method) >= 2:
                    raw_cls = str(cm_method[0] or "")
                    method_name = str(cm_method[1] or "")
                    descriptor = ""
                    if len(cm_method) >= 3 and cm_method[2] is not None:
                        proto = cm_method[2]
                        if isinstance(proto, str):
                            descriptor = proto
                        elif isinstance(proto, (list, tuple)) and len(proto) >= 2:
                            ret_type = str(proto[0] or "")
                            params = str(proto[1] or "").replace(" ", "")
                            descriptor = f"({params}){ret_type}"
                    if raw_cls and method_name:
                        return _format_dalvik_class_name(raw_cls), method_name, descriptor
            except Exception:
                pass

    # 3. Last-resort fallback via instruction disassembly string
    try:
        if hasattr(inst, "get_output") and callable(inst.get_output):
            output = inst.get_output()
            if isinstance(output, str) and "->" in output:
                target_part = output.split(",")[-1].strip()
                parsed = _split_method_reference(target_part)
                if parsed is not None:
                    return parsed
    except Exception:
        pass

    return None


def _resolve_const_string(inst, dex, op_name: str) -> str | None:
    # 1. Direct Androguard 4.x raw string accessor
    try:
        if hasattr(inst, "get_raw_string") and callable(inst.get_raw_string):
            raw_val = inst.get_raw_string()
            if isinstance(raw_val, str):
                return raw_val
    except Exception:
        pass

    # 2. Translated kind accessor
    try:
        if hasattr(inst, "get_translated_kind") and callable(inst.get_translated_kind):
            translated = inst.get_translated_kind()
            if isinstance(translated, str):
                return translated
    except Exception:
        pass

    # 3. String pool index lookup (with unsigned 32-bit mask for const-string/jumbo)
    str_idx: int | None = None
    if op_name == "const-string/jumbo":
        raw_jumbo_idx = getattr(inst, "BBBBBBBB", None)
        if isinstance(raw_jumbo_idx, int):
            str_idx = raw_jumbo_idx & 0xFFFFFFFF
    else:
        raw_idx = getattr(inst, "BBBB", None)
        if isinstance(raw_idx, int):
            str_idx = raw_idx & 0xFFFF

    if str_idx is not None:
        cm = getattr(inst, "cm", None)
        if cm is not None and hasattr(cm, "get_string") and callable(cm.get_string):
            try:
                val = cm.get_string(str_idx)
                if isinstance(val, str):
                    return val
            except Exception:
                pass

        if dex is not None and hasattr(dex, "get_string") and callable(dex.get_string):
            try:
                val = dex.get_string(str_idx)
                if isinstance(val, str):
                    return val
            except Exception:
                pass

    return None


def _split_field_reference(raw_ref: str) -> tuple[str, str, str] | None:
    if "->" not in raw_ref:
        return None
    raw_cls, rest = raw_ref.split("->", 1)
    parts = rest.strip().split(None, 1)
    field_name = parts[0] if parts else ""
    raw_type = parts[1].strip() if len(parts) > 1 else ""
    if not raw_cls or not field_name:
        return None
    formatted_type = _format_dalvik_type_name(raw_type) if raw_type else ""
    return _format_dalvik_class_name(raw_cls), field_name, formatted_type


def _resolve_field_reference(inst, dex, op_name: str) -> tuple[str, str, str] | None:
    # 1. Primary Androguard 4.x translated kind ("Lowner/Class;->fieldName Lfield/Type;")
    try:
        if hasattr(inst, "get_translated_kind") and callable(inst.get_translated_kind):
            translated = inst.get_translated_kind()
            if isinstance(translated, str):
                parsed = _split_field_reference(translated)
                if parsed is not None:
                    return parsed
    except Exception:
        pass

    # 2. Fallback via field index (CCCC for iget* format 22c, BBBB for sget* format 21c)
    field_idx = getattr(inst, "CCCC" if op_name.startswith("iget") else "BBBB", None)
    if isinstance(field_idx, int):
        cm = getattr(inst, "cm", None)
        if cm is not None and hasattr(cm, "get_field") and callable(cm.get_field):
            try:
                field_tuple = cm.get_field(field_idx)
                if isinstance(field_tuple, (list, tuple)) and len(field_tuple) >= 3:
                    raw_cls = str(field_tuple[0] or "")
                    raw_type = str(field_tuple[1] or "")
                    field_name = str(field_tuple[2] or "")
                    if raw_cls and field_name:
                        return (
                            _format_dalvik_class_name(raw_cls),
                            field_name,
                            _format_dalvik_type_name(raw_type) if raw_type else "",
                        )
            except Exception:
                pass

        if dex is not None and hasattr(dex, "get_cm_field") and callable(dex.get_cm_field):
            try:
                field_tuple = dex.get_cm_field(field_idx)
                if isinstance(field_tuple, (list, tuple)) and len(field_tuple) >= 3:
                    raw_cls = str(field_tuple[0] or "")
                    raw_type = str(field_tuple[1] or "")
                    field_name = str(field_tuple[2] or "")
                    if raw_cls and field_name:
                        return (
                            _format_dalvik_class_name(raw_cls),
                            field_name,
                            _format_dalvik_type_name(raw_type) if raw_type else "",
                        )
            except Exception:
                pass

    return None


def _is_android_framework_class(class_name: str) -> bool:
    return class_name == "android.R" or class_name.startswith(ANDROID_FRAMEWORK_PREFIXES)


def _is_java_networking_class(class_name: str) -> bool:
    return class_name.startswith(JAVA_NETWORKING_PREFIXES)


def _is_system_runtime_class(class_name: str) -> bool:
    return class_name in SYSTEM_RUNTIME_CLASSES or class_name.startswith(SYSTEM_RUNTIME_PREFIXES)


def _is_notable_api(inv: dict) -> bool:
    return bool(
        inv.get("is_java_networking")
        or inv.get("is_android_framework")
        or inv.get("is_system_runtime")
    )


def extract_dex_method_invocations(apk: APK) -> dict:
    dex_blobs, enum_error = _collect_dex_blobs(apk)
    if enum_error:
        return {
            "total_raw_invocations": 0,
            "unique_call_edges": 0,
            "methods_with_invocations": 0,
            "methods_with_strings": 0,
            "methods_with_field_reads": 0,
            "correlated_methods_count": 0,
            "android_framework_unique": 0,
            "android_framework_raw": 0,
            "java_networking_unique": 0,
            "java_networking_raw": 0,
            "dex_files": [],
            "error": enum_error,
        }

    dex_results: list[dict] = []
    total_raw_invocations = 0
    total_unique_edges = 0
    total_methods_with_invocations = 0
    total_methods_with_strings = 0
    total_methods_with_field_reads = 0
    total_correlated_methods = 0
    android_framework_unique = 0
    android_framework_raw = 0
    java_networking_unique = 0
    java_networking_raw = 0

    for dex_name, raw_bytes, read_error in dex_blobs:
        if read_error or raw_bytes is None:
            dex_results.append({
                "name": dex_name,
                "raw_invocations": 0,
                "unique_edges": 0,
                "callers": [],
                "error": read_error or "Missing DEX bytes",
            })
            continue

        if DEX is None:
            dex_results.append({
                "name": dex_name,
                "raw_invocations": 0,
                "unique_edges": 0,
                "callers": [],
                "error": "Androguard DEX parser unavailable",
            })
            continue

        try:
            dex = DEX(raw_bytes)
            raw_classes = dex.get_classes() or []
        except Exception as exc:
            dex_results.append({
                "name": dex_name,
                "raw_invocations": 0,
                "unique_edges": 0,
                "callers": [],
                "error": f"Failed to parse DEX bytecode: {exc}",
            })
            continue

        caller_entries: list[dict] = []
        dex_raw_count = 0
        dex_unique_count = 0

        for cls in raw_classes:
            try:
                raw_cls_name = cls.get_name() or ""
            except Exception:
                raw_cls_name = ""

            caller_class = (
                _format_dalvik_class_name(raw_cls_name) if raw_cls_name else "<unnamed_class>"
            )

            try:
                raw_methods = cls.get_methods() or []
            except Exception:
                raw_methods = []

            for method in raw_methods:
                try:
                    m_name = method.get_name() or "<unnamed_method>"
                except Exception:
                    m_name = "<unnamed_method>"

                try:
                    m_desc = method.get_descriptor() or ""
                except Exception:
                    m_desc = ""

                caller_method = f"{m_name}{m_desc}" if m_desc else m_name

                try:
                    instructions = list(method.get_instructions())
                except Exception:
                    instructions = []

                if not instructions:
                    continue

                edge_map: dict[tuple[str, str, str], dict] = {}
                method_strings: list[str] = []
                seen_strings: set[str] = set()
                method_fields: list[dict] = []
                seen_fields: set[tuple[str, str, str]] = set()

                for inst in instructions:
                    try:
                        op_name = inst.get_name() if hasattr(inst, "get_name") else ""
                    except Exception:
                        op_name = ""

                    if op_name in STANDARD_INVOKE_OPCODES:
                        resolved = _resolve_invoked_method(inst, dex)
                        if resolved is None:
                            continue

                        target_class, target_method, target_descriptor = resolved
                        dex_raw_count += 1
                        total_raw_invocations += 1

                        is_android = _is_android_framework_class(target_class)
                        is_java_net = _is_java_networking_class(target_class)
                        is_sys_runtime = _is_system_runtime_class(target_class)

                        if is_android:
                            android_framework_raw += 1
                        if is_java_net:
                            java_networking_raw += 1

                        edge_key = (target_class, target_method, target_descriptor)
                        if edge_key not in edge_map:
                            edge_map[edge_key] = {
                                "target_class": target_class,
                                "target_method": target_method,
                                "target_descriptor": target_descriptor,
                                "is_android_framework": is_android,
                                "is_java_networking": is_java_net,
                                "is_system_runtime": is_sys_runtime,
                                "count": 1,
                            }
                            if is_android:
                                android_framework_unique += 1
                            if is_java_net:
                                java_networking_unique += 1
                        else:
                            edge_map[edge_key]["count"] += 1

                    elif op_name in CONST_STRING_OPCODES:
                        str_val = _resolve_const_string(inst, dex, op_name)
                        if isinstance(str_val, str) and str_val and str_val not in seen_strings:
                            seen_strings.add(str_val)
                            method_strings.append(str_val)

                    elif op_name in FIELD_READ_OPCODES:
                        field_ref = _resolve_field_reference(inst, dex, op_name)
                        if field_ref is not None and field_ref not in seen_fields:
                            seen_fields.add(field_ref)
                            owner_cls, f_name, f_type = field_ref
                            method_fields.append({
                                "owner_class": owner_cls,
                                "field_name": f_name,
                                "field_type": f_type,
                                "is_framework_field": (
                                    _is_android_framework_class(owner_cls)
                                    or owner_cls.startswith(("java.", "javax.", "dalvik."))
                                ),
                            })

                if method_strings:
                    total_methods_with_strings += 1
                if method_fields:
                    total_methods_with_field_reads += 1

                invocations_list = list(edge_map.values())
                if invocations_list:
                    dex_unique_count += len(invocations_list)
                    total_unique_edges += len(invocations_list)
                    total_methods_with_invocations += 1

                    notable_invocations = [inv for inv in invocations_list if _is_notable_api(inv)]
                    framework_fields = [fld for fld in method_fields if fld["is_framework_field"]]
                    if notable_invocations and (method_strings or framework_fields):
                        total_correlated_methods += 1

                if invocations_list or method_strings or method_fields:
                    caller_entries.append({
                        "caller_class": caller_class,
                        "caller_method": caller_method,
                        "strings": method_strings,
                        "field_references": method_fields,
                        "invocations": invocations_list,
                    })

        dex_results.append({
            "name": dex_name,
            "raw_invocations": dex_raw_count,
            "unique_edges": dex_unique_count,
            "callers": caller_entries,
            "error": None,
        })

    return {
        "total_raw_invocations": total_raw_invocations,
        "unique_call_edges": total_unique_edges,
        "methods_with_invocations": total_methods_with_invocations,
        "methods_with_strings": total_methods_with_strings,
        "methods_with_field_reads": total_methods_with_field_reads,
        "correlated_methods_count": total_correlated_methods,
        "android_framework_unique": android_framework_unique,
        "android_framework_raw": android_framework_raw,
        "java_networking_unique": java_networking_unique,
        "java_networking_raw": java_networking_raw,
        "dex_files": dex_results,
        "error": None,
    }


# ==============================================================================
# Isolated Rule-Based Behaviour Detection Layer
# ==============================================================================

def detect_device_identifier_access(invocation_analysis: dict) -> dict:
    """
    Rule BD-001: Potential Device Identifier Access.
    Evaluates already-extracted per-method strings, API invocations, and field reads
    without modifying extraction state or claiming runtime execution/malware intent.
    """
    rule_meta = {
        "rule_id": "BD-001",
        "rule_name": "Potential Device Identifier Access",
        "relevance": (
            "Constants such as 'android_id', APIs such as Settings.Secure.getString() or "
            "TelephonyManager/Build identifier getters, and fields such as Build.SERIAL are used "
            "on Android to retrieve device- or hardware-scoped identifiers. In forensic investigations, "
            "these references help locate device fingerprinting, installation tracking, or telemetry "
            "attribution logic (though legitimate apps also use them for diagnostics or licensing)."
        ),
    }

    if invocation_analysis.get("error"):
        return {
            **rule_meta,
            "findings": [],
            "error": invocation_analysis["error"],
        }

    findings: list[dict] = []
    seen_methods: set[tuple[str, str, str]] = set()

    for dex_entry in invocation_analysis.get("dex_files", []):
        dex_name = dex_entry.get("name", "unknown.dex")
        for caller in dex_entry.get("callers", []):
            caller_class = caller.get("caller_class", "<unnamed_class>")
            caller_method = caller.get("caller_method", "<unnamed_method>")
            method_key = (dex_name, caller_class, caller_method)
            if method_key in seen_methods:
                continue

            matched_strings: list[str] = []
            seen_str: set[str] = set()
            for lit in caller.get("strings", []):
                normalized = lit.strip().lower()
                if normalized in DEVICE_ID_STRING_INDICATORS and lit not in seen_str:
                    seen_str.add(lit)
                    matched_strings.append(lit)

            matched_apis: list[dict] = []
            seen_api: set[tuple[str, str, str]] = set()
            for inv in caller.get("invocations", []):
                api_pair = (inv.get("target_class", ""), inv.get("target_method", ""))
                api_sig_key = (
                    inv.get("target_class", ""),
                    inv.get("target_method", ""),
                    inv.get("target_descriptor", ""),
                )
                if api_pair in DEVICE_ID_API_INDICATORS and api_sig_key not in seen_api:
                    seen_api.add(api_sig_key)
                    matched_apis.append(inv)

            matched_fields: list[dict] = []
            seen_fld: set[tuple[str, str]] = set()
            for fld in caller.get("field_references", []):
                fld_pair = (fld.get("owner_class", ""), fld.get("field_name", ""))
                if fld_pair in DEVICE_ID_FIELD_INDICATORS and fld_pair not in seen_fld:
                    seen_fld.add(fld_pair)
                    matched_fields.append(fld)

            if not (matched_strings or matched_apis or matched_fields):
                continue

            seen_methods.add(method_key)
            evidence_categories = sum(
                bool(bucket) for bucket in (matched_strings, matched_apis, matched_fields)
            )
            findings.append({
                "dex_name": dex_name,
                "caller_class": caller_class,
                "caller_method": caller_method,
                "inferred_behaviour": "Potential Device Identifier Access (Static Indicator Match)",
                "evidence_categories_count": evidence_categories,
                "matched_strings": matched_strings,
                "matched_apis": matched_apis,
                "matched_fields": matched_fields,
            })

    return {
        **rule_meta,
        "findings": findings,
        "error": None,
    }


def detect_location_data_access(
    invocation_analysis: dict, permissions: list[str] | None = None
) -> dict:
    """
    Rule BD-002: Potential Location Data Access.
    Correlates already-extracted Manifest location permissions with method-level
    LocationManager / FusedLocationProviderClient API invocations, distinguishing
    evidence strength without claiming runtime location collection or tracking.
    """
    rule_meta = {
        "rule_id": "BD-002",
        "rule_name": "Potential Location Data Access",
        "relevance": (
            "Manifest permissions such as ACCESS_FINE_LOCATION / ACCESS_COARSE_LOCATION / "
            "ACCESS_BACKGROUND_LOCATION and APIs in LocationManager or FusedLocationProviderClient "
            "are used on Android to query last-known coordinates or subscribe to location updates. "
            "In forensic investigations, identifying these declarations and call sites helps locate "
            "geofencing, navigation, or location-telemetry code (though presence alone does not confirm "
            "runtime location retrieval or external transmission)."
        ),
    }

    declared_location_perms = sorted(
        {
            perm.strip()
            for perm in (permissions or [])
            if isinstance(perm, str) and perm.strip() in LOCATION_PERMISSION_INDICATORS
        }
    )

    if invocation_analysis.get("error"):
        return {
            **rule_meta,
            "findings": [],
            "error": invocation_analysis["error"],
        }

    findings: list[dict] = []
    seen_methods: set[tuple[str, str, str]] = set()

    for dex_entry in invocation_analysis.get("dex_files", []):
        dex_name = dex_entry.get("name", "unknown.dex")
        for caller in dex_entry.get("callers", []):
            caller_class = caller.get("caller_class", "<unnamed_class>")
            caller_method = caller.get("caller_method", "<unnamed_method>")
            method_key = (dex_name, caller_class, caller_method)
            if method_key in seen_methods:
                continue

            matched_apis: list[dict] = []
            seen_api: set[tuple[str, str, str]] = set()
            for inv in caller.get("invocations", []):
                api_pair = (inv.get("target_class", ""), inv.get("target_method", ""))
                api_sig_key = (
                    inv.get("target_class", ""),
                    inv.get("target_method", ""),
                    inv.get("target_descriptor", ""),
                )
                if api_pair in LOCATION_API_INDICATORS and api_sig_key not in seen_api:
                    seen_api.add(api_sig_key)
                    matched_apis.append(inv)

            if not matched_apis:
                continue

            seen_methods.add(method_key)
            if declared_location_perms:
                evidence_level = (
                    "Permission + API reference "
                    "(stronger static evidence of potential location access; not proof of execution)"
                )
            else:
                evidence_level = (
                    "API reference only "
                    "(static API reference found; not proof of execution)"
                )

            findings.append({
                "dex_name": dex_name,
                "caller_class": caller_class,
                "caller_method": caller_method,
                "inferred_behaviour": "Potential Location Data Access (Static Indicator Match)",
                "evidence_level": evidence_level,
                "matched_permissions": declared_location_perms,
                "matched_apis": matched_apis,
            })

    # If location permissions are declared in Manifest but no DEX method references location APIs,
    # surface a single Manifest-level Permission-only finding without duplicating permissions.
    if not findings and declared_location_perms:
        findings.append({
            "dex_name": "AndroidManifest.xml",
            "caller_class": "AndroidManifest.xml (Application-level declaration)",
            "caller_method": "N/A (No method-level location API reference observed in DEX)",
            "inferred_behaviour": "Potential Location Data Access (Manifest Permission Declaration Only)",
            "evidence_level": (
                "Permission only "
                "(permission declared in Manifest; not proof of location access)"
            ),
            "matched_permissions": declared_location_perms,
            "matched_apis": [],
        })

    return {
        **rule_meta,
        "findings": findings,
        "error": None,
    }


def run_behaviour_detection(
    invocation_analysis: dict, permissions: list[str] | None = None
) -> dict:
    device_id_rule = detect_device_identifier_access(invocation_analysis)
    location_rule = detect_location_data_access(invocation_analysis, permissions)
    rules = [device_id_rule, location_rule]
    total_findings = sum(len(r.get("findings", [])) for r in rules)
    return {
        "total_rules_evaluated": len(rules),
        "total_findings": total_findings,
        "rules": rules,
    }
# ==============================================================================
# APK Signing & X.509 Certificate Analysis
# ==============================================================================

def _format_utc_iso(dt_value) -> str | None:
    if dt_value is None:
        return None
    try:
        if dt_value.tzinfo is None:
            dt_value = dt_value.replace(tzinfo=timezone.utc)
        else:
            dt_value = dt_value.astimezone(timezone.utc)
        return dt_value.isoformat()
    except Exception:
        return str(dt_value)

        
def _parse_single_x509_certificate(cert_obj) -> dict:
    from asn1crypto import x509 as asn1_x509

    cert = None
    der_bytes = None

    if isinstance(cert_obj, (bytes, bytearray, memoryview)):
        der_bytes = bytes(cert_obj)
    elif isinstance(cert_obj, asn1_x509.Certificate):
        cert = cert_obj
        der_bytes = cert.dump()
    elif hasattr(cert_obj, "dump") and callable(cert_obj.dump):
        der_bytes = cert_obj.dump()
    else:
        raise TypeError(f"Unsupported certificate object type: {type(cert_obj).__name__}")

    if cert is None and der_bytes is not None:
        try:
            cert = asn1_x509.Certificate.load(der_bytes)
        except Exception:
            cert = None

    sha256_fp = hashlib.sha256(der_bytes).hexdigest()

    if cert is None:
        subject_raw = getattr(cert_obj, "subject", None)
        issuer_raw = getattr(cert_obj, "issuer", None)
        subject_str = getattr(subject_raw, "human_friendly", str(subject_raw)) if subject_raw is not None else None
        issuer_str = getattr(issuer_raw, "human_friendly", str(issuer_raw)) if issuer_raw is not None else None
        is_self_issued = (
            (subject_str == issuer_str)
            if (subject_str is not None and issuer_str is not None)
            else None
        )
        return {
            "subject": subject_str,
            "issuer": issuer_str,
            "is_self_issued": is_self_issued,
            "serial_number": None,
            "serial_number_hex": None,
            "valid_from": None,
            "valid_until": None,
            "sha256_fingerprint": sha256_fp,
            "signature_algorithm": None,
            "public_key_algorithm": None,
            "public_key_bits": None,
        }

    subject_str = cert.subject.human_friendly
    issuer_str = cert.issuer.human_friendly
    is_self_issued = (cert.subject == cert.issuer) or (subject_str == issuer_str)

    serial_int = int(cert.serial_number)
    serial_hex = format(serial_int, "x")

    validity = cert["tbs_certificate"]["validity"]
    valid_from = _format_utc_iso(validity["not_before"].native)
    valid_until = _format_utc_iso(validity["not_after"].native)

    try:
        sig_algo = str(cert["signature_algorithm"]["algorithm"].native)
    except Exception:
        sig_algo = str(cert.signature_algo)

    pub_algo = None
    pub_bits = None
    try:
        pub_key = cert.public_key
        pub_algo = str(pub_key.algorithm) if getattr(pub_key, "algorithm", None) else None
        bit_size = getattr(pub_key, "bit_size", None)
        if isinstance(bit_size, int):
            pub_bits = bit_size
    except Exception:
        pass

    return {
        "subject": subject_str,
        "issuer": issuer_str,
        "is_self_issued": is_self_issued,
        "serial_number": serial_int,
        "serial_number_hex": serial_hex,
        "valid_from": valid_from,
        "valid_until": valid_until,
        "sha256_fingerprint": sha256_fp,
        "signature_algorithm": sig_algo,
        "public_key_algorithm": pub_algo,
        "public_key_bits": pub_bits,
    }

def extract_apk_certificates(apk: APK) -> dict:
    """
    Extracts APK signing scheme presence (v1/v2/v3) and deduplicated X.509
    certificate metadata via Androguard 4.1.4 (with asn1crypto PKCS#7 fallback).
    Distinguishes signing-block presence from full cryptographic verification.
    """
    errors: list[str] = []

    def _safe_bool_call(method_name: str) -> bool | None:
        fn = getattr(apk, method_name, None)
        if not callable(fn):
            return None
        try:
            return bool(fn())
        except Exception as exc:
            errors.append(f"{method_name}() failed: {exc}")
            return None

    is_signed = _safe_bool_call("is_signed")
    v1_present = _safe_bool_call("is_signed_v1")
    v2_present = _safe_bool_call("is_signed_v2")
    v3_present = _safe_bool_call("is_signed_v3")

    raw_certs: list = []
    certs_extracted = False

    if hasattr(apk, "get_certificates") and callable(apk.get_certificates):
        try:
            fetched = apk.get_certificates()
            if fetched:
                raw_certs.extend(fetched)
            certs_extracted = True
        except Exception as exc:
            errors.append(f"get_certificates() failed: {exc}")

    # Query scheme-specific getters if unified get_certificates() returned nothing
    if not raw_certs:
        for getter_name in (
            "get_certificates_v1",
            "get_certificates_v2",
            "get_certificates_v3",
            "get_certificates_der_v2",
            "get_certificates_der_v3",
        ):
            getter = getattr(apk, getter_name, None)
            if not callable(getter):
                continue
            try:
                items = getter()
                if items:
                    raw_certs.extend(items)
                certs_extracted = True
            except Exception as exc:
                errors.append(f"{getter_name}() failed: {exc}")

    # Direct PKCS#7 fallback for META-INF/*.RSA|DSA|EC entries if still empty
    if not raw_certs:
        try:
            from asn1crypto import cms as asn1_cms

            sig_names: list[str] = []
            if hasattr(apk, "get_signature_names") and callable(apk.get_signature_names):
                sig_names = list(apk.get_signature_names() or [])
            if not sig_names:
                sig_names = [
                    f for f in (apk.get_files() or [])
                    if isinstance(f, str)
                    and f.upper().startswith("META-INF/")
                    and f.upper().endswith((".RSA", ".DSA", ".EC"))
                ]

            for sig_file in sig_names:
                try:
                    sig_bytes = apk.get_file(sig_file)
                    if not sig_bytes:
                        continue
                    content_info = asn1_cms.ContentInfo.load(sig_bytes)
                    signed_data = content_info["content"]
                    cert_set = signed_data["certificates"]
                    if cert_set is not None:
                        for cert_choice in cert_set:
                            raw_certs.append(cert_choice.chosen)
                        certs_extracted = True
                except Exception as exc:
                    errors.append(f"PKCS#7 fallback failed for '{sig_file}': {exc}")
        except Exception as exc:
            errors.append(f"asn1crypto CMS fallback unavailable: {exc}")

    unique_certs: list[dict] = []
    seen_fingerprints: set[str] = set()

    for cert_item in raw_certs:
        if cert_item is None:
            continue
        try:
            parsed = _parse_single_x509_certificate(cert_item)
        except Exception as exc:
            errors.append(f"Failed to parse X.509 certificate entry: {exc}")
            continue

        fp = parsed["sha256_fingerprint"]
        if fp not in seen_fingerprints:
            seen_fingerprints.add(fp)
            unique_certs.append(parsed)

    if is_signed is None and unique_certs:
        is_signed = True

    return {
        "signing_schemes": {
            "is_signed": is_signed,
            "v1": v1_present,
            "v2": v2_present,
            "v3": v3_present,
            "v4": "Unavailable / unverifiable from standalone APK (requires external .idsig file)",
        },
        "certificate_count": len(unique_certs),
        "certificates_available": certs_extracted,
        "certificates": unique_certs,
        "verification_note": (
            "Signing scheme flags indicate presence of signature blocks/files in the APK; "
            "they do not establish full cryptographic signature chain or digest integrity verification. "
            "Self-issued or expired certificates are neutral static observations."
        ),
        "error": "; ".join(errors) if errors else None,
    }  

def print_certificate_analysis(cert_analysis: dict) -> None:
    print("\n=== APK Signing & Certificate Analysis ===")
    print(f"Note: {cert_analysis['verification_note']}")

    schemes = cert_analysis.get("signing_schemes", {})
    print("Signing Schemes:")
    print(f"  - Signed (Any Scheme) : {schemes.get('is_signed')}")
    print(f"  - APK Signature v1    : {schemes.get('v1')}")
    print(f"  - APK Signature v2    : {schemes.get('v2')}")
    print(f"  - APK Signature v3    : {schemes.get('v3')}")
    print(f"  - APK Signature v4    : {schemes.get('v4')}")

    if cert_analysis.get("error"):
        print(f"  [Certificate Warning/Error] {cert_analysis['error']}")

    certs = cert_analysis.get("certificates", [])
    print(f"\nSigning Certificates ({len(certs)} unique):")
    if not cert_analysis.get("certificates_available", False) and not certs:
        print("  Certificate data unavailable due to parsing error.")
        return
    if not certs:
        print("  None found (APK appears unsigned or contains no extractable certificates)")
        return

    for idx, cert in enumerate(certs, start=1):
        print(f"  [Certificate {idx}]")
        print(f"    Subject              : {cert.get('subject')}")
        print(f"    Issuer               : {cert.get('issuer')}")
        print(f"    Self-Issued          : {cert.get('is_self_issued')} (subject == issuer)")
        print(
            f"    Serial Number        : {cert.get('serial_number')} "
            f"(hex: {cert.get('serial_number_hex')})"
        )
        print(f"    Valid From (UTC)     : {cert.get('valid_from')}")
        print(f"    Valid Until (UTC)    : {cert.get('valid_until')}")
        print(f"    Certificate SHA-256  : {cert.get('sha256_fingerprint')}")
        print(f"    Signature Algorithm  : {cert.get('signature_algorithm')}")
        pub_algo = cert.get("public_key_algorithm") or "Unavailable"
        pub_bits = cert.get("public_key_bits")
        bits_suffix = f" ({pub_bits} bits)" if pub_bits is not None else ""
        print(f"    Public Key           : {pub_algo}{bits_suffix}")
# ==============================================================================
# Isolated Source-Tagged Endpoint Extraction & C2 Infrastructure Analysis
# ==============================================================================

_INFRA_URL_RE = re.compile(
    r"\b(?:https?|wss?|ftp|tcp)://[^\s\"'<>\\\]\)]+",
    re.IGNORECASE,
)
_INFRA_TCP_COLON_RE = re.compile(
    r"(?<![\w.])tcp:(?P<host>\[[0-9a-fA-F:]+\]|(?:\d{1,3}\.){3}\d{1,3}|[a-zA-Z0-9.-]+):(?P<port>\d{1,5})(?![\w.])",
    re.IGNORECASE,
)
_INFRA_HOST_PORT_RE = re.compile(
    r"(?<![\w.@/:-])(?P<host>\[[0-9a-fA-F:]+\]|(?:\d{1,3}\.){3}\d{1,3}|(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,24}|onion)):(?P<port>\d{1,5})(?![\w.])",
    re.IGNORECASE,
)
_INFRA_IPV4_RE = re.compile(
    r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.])"
)
_INFRA_DOMAIN_RE = re.compile(
    r"(?<![\w.@/-])((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,24}|onion))(?![\w.-])",
    re.IGNORECASE,
)
_INFRA_VERSION_PREFIX_RE = re.compile(
    r"(?:^|[\s\"'(=:_-])(?:v|ver|version|build|sdk|api)[\s=:_.-]*$",
    re.IGNORECASE,
)
_INFRA_DEX_DESCRIPTOR_RE = re.compile(r"^L[a-zA-Z0-9_/$]+;$")

_INFRA_DEFAULT_PORTS = {
    "http": 80,
    "https": 443,
    "ws": 80,
    "wss": 443,
    "ftp": 21,
}
_INFRA_CLEARTEXT_SCHEMES = {"http", "ws", "ftp", "tcp"}

_INFRA_COMMON_TLDS = {
    "com", "net", "org", "io", "info", "biz", "co", "in", "uk", "us", "de",
    "ru", "cn", "me", "xyz", "top", "site", "online", "live", "club", "vip",
    "app", "dev", "tech", "cloud", "pro", "cc", "pw", "tk", "ml", "ga", "cf",
    "gq", "onion", "edu", "gov", "mil", "eu", "jp", "br", "fr", "au", "ca",
    "nl", "se", "ch", "it", "es", "pl", "sg", "hk", "tw", "kr",
}
_INFRA_IGNORED_HOSTS = {
    "localhost",
    "schemas.android.com",
    "www.w3.org",
    "xmlpull.org",
    "schemas.xmlsoap.org",
    "ns.adobe.com",
}
_INFRA_IGNORED_URL_HOST_PREFIXES = (
    "schemas.android.com",
    "www.w3.org",
    "xmlpull.org",
    "schemas.xmlsoap.org",
    "ns.adobe.com",
)
_INFRA_IGNORED_DOMAIN_PREFIXES = (
    "android.", "androidx.", "java.", "javax.", "kotlin.", "kotlinx.",
    "dalvik.", "junit.", "org.apache.", "org.json.", "com.google.android.",
    "io.flutter.",
)
_INFRA_BINARY_EXTENSIONS = (
    ".dex", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico",
    ".so", ".ttf", ".otf", ".mp3", ".mp4", ".ogg", ".wav", ".arsc",
    ".rsa", ".dsa", ".ec", ".bin", ".zip", ".jar", ".apk", ".class",
)
_INFRA_OTHER_TEXT_EXTENSIONS = (
    ".txt", ".json", ".cfg", ".conf", ".ini", ".properties", ".html",
    ".htm", ".js", ".csv", ".yml", ".yaml", ".url", ".md",
)
_INFRA_EXTRA_NET_CLASS_PREFIXES = (
    "okhttp3.",
    "retrofit2.",
    "org.apache.http.",
    "com.android.volley.",
    "io.ktor.",
    "java.nio.channels.SocketChannel",
    "java.nio.channels.DatagramChannel",
)
_INFRA_WEBVIEW_NET_METHODS = {"loadUrl", "postUrl", "evaluateJavascript"}
_INFRA_MAX_TEXT_READ_BYTES = 2 * 1024 * 1024

# Explicit RFC network tables prevent Python-version drift (e.g. RFC 5737 TEST-NET)
_IPV4_RFC1918_PRIVATE = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_IPV4_RESERVED_DETAILS = (
    (ipaddress.IPv4Network("100.64.0.0/10"), "shared_address_space_rfc6598"),
    (ipaddress.IPv4Network("192.0.0.0/24"), "ietf_protocol_assignments"),
    (ipaddress.IPv4Network("192.0.2.0/24"), "documentation_rfc5737"),
    (ipaddress.IPv4Network("198.51.100.0/24"), "documentation_rfc5737"),
    (ipaddress.IPv4Network("203.0.113.0/24"), "documentation_rfc5737"),
    (ipaddress.IPv4Network("198.18.0.0/15"), "benchmarking_rfc2544"),
    (ipaddress.IPv4Network("224.0.0.0/4"), "multicast"),
    (ipaddress.IPv4Network("240.0.0.0/4"), "future_use_or_broadcast"),
    (ipaddress.IPv4Network("0.0.0.0/8"), "this_network_rfc1122"),
)
_IPV6_ULA_PRIVATE = ipaddress.IPv6Network("fc00::/7")
_IPV6_DOC_RESERVED = ipaddress.IPv6Network("2001:db8::/32")


def _classify_ip_scope(host: str | None) -> tuple[str, str | None]:
    if not host:
        return "not_applicable", None
    cleaned = host.strip().strip("[]")
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return "not_applicable", None

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if addr.is_unspecified:
        return "unspecified", "unspecified_address"
    if addr.is_loopback:
        return "loopback", "loopback_address"
    if addr.is_link_local:
        return "link_local", "link_local_address"

    if isinstance(addr, ipaddress.IPv4Address):
        for net in _IPV4_RFC1918_PRIVATE:
            if addr in net:
                return "private", "rfc1918_private"
        for net, detail in _IPV4_RESERVED_DETAILS:
            if addr in net:
                return "reserved", detail
        if addr.is_reserved or not addr.is_global:
            return "reserved", "other_reserved"
        return "public", "globally_routable"

    if addr.is_multicast:
        return "reserved", "multicast"
    if addr in _IPV6_ULA_PRIVATE:
        return "private", "rfc4193_unique_local"
    if addr in _IPV6_DOC_RESERVED:
        return "reserved", "documentation_rfc3849"
    if addr.is_reserved or not addr.is_global:
        return "reserved", "other_reserved"
    return "public", "globally_routable"


def _is_valid_port(port_val: int | None) -> bool:
    return port_val is not None and 1 <= port_val <= 65535


def _is_valid_ip_literal(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip("[]"))
        return True
    except ValueError:
        return False


def _is_valid_domain_candidate(domain: str, package_name: str | None = None) -> bool:
    low = domain.lower().strip(".")
    if not low or low in _INFRA_IGNORED_HOSTS:
        return False
    if any(low.startswith(prefix) for prefix in _INFRA_IGNORED_DOMAIN_PREFIXES):
        return False
    if package_name:
        pkg_low = package_name.lower().strip()
        if pkg_low and (low == pkg_low or low.startswith(pkg_low + ".")):
            return False
    parts = low.split(".")
    if len(parts) < 2:
        return False
    tld = parts[-1]
    if tld not in _INFRA_COMMON_TLDS:
        return False
    return True


def _format_host_for_url(host: str) -> str:
    clean = host.strip("[]").lower()
    return f"[{clean}]" if ":" in clean else clean


def _build_endpoint_record(
    indicator: str,
    raw_example: str,
    indicator_type: str,
    scheme: str | None,
    host: str | None,
    port: int | None,
    path: str | None,
    query_keys: list[str],
) -> dict:
    ip_scope, ip_scope_detail = _classify_ip_scope(host)
    norm_scheme = scheme.lower() if scheme else None
    is_cleartext = (
        norm_scheme in _INFRA_CLEARTEXT_SCHEMES if norm_scheme else None
    )
    default_port = _INFRA_DEFAULT_PORTS.get(norm_scheme) if norm_scheme else None
    if port is not None and default_port is not None:
        is_non_standard_port: bool | None = (port != default_port)
    elif port is not None and norm_scheme == "tcp":
        is_non_standard_port = True
    else:
        is_non_standard_port = None

    return {
        "indicator": indicator,
        "raw_example": raw_example,
        "indicator_type": indicator_type,
        "scheme": norm_scheme,
        "host": host.strip("[]").lower() if host else None,
        "port": port,
        "is_non_standard_port": is_non_standard_port,
        "path": path or None,
        "query_keys": query_keys,
        "is_cleartext_scheme": is_cleartext,
        "ip_scope": ip_scope,
        "ip_scope_detail": ip_scope_detail,
        "is_onion_domain": bool(host and host.lower().endswith(".onion")),
    }


def _extract_endpoints_from_string(raw_text: str, package_name: str | None = None) -> list[dict]:
    if not raw_text or not isinstance(raw_text, str):
        return []
    stripped = raw_text.strip()
    if not stripped or _INFRA_DEX_DESCRIPTOR_RE.match(stripped):
        return []

    text = raw_text.replace(r"\/", "/") if r"\/" in raw_text else raw_text
    occupied: list[tuple[int, int]] = []
    results: list[dict] = []

    def _overlaps(start: int, end: int) -> bool:
        return any(not (end <= s or start >= e) for s, e in occupied)

    # 1. URLs (http, https, ws, wss, ftp, tcp)
    for match in _INFRA_URL_RE.finditer(text):
        raw_url = match.group(0).rstrip(".,;:!?'\"")
        if raw_url.endswith(")") and "(" not in raw_url:
            raw_url = raw_url.rstrip(")")
        start = match.start()
        end = start + len(raw_url)
        try:
            parsed = urlsplit(raw_url)
            scheme = (parsed.scheme or "").lower()
            host = parsed.hostname
            port = parsed.port  # may raise ValueError on invalid port
        except ValueError:
            continue

        if not scheme or not host:
            continue
        if any(host.lower() == p or host.lower().endswith("." + p) for p in _INFRA_IGNORED_URL_HOST_PREFIXES):
            occupied.append((start, end))
            continue
        if port is not None and not _is_valid_port(port):
            continue

        formatted_host = _format_host_for_url(host)
        netloc = f"{formatted_host}:{port}" if port is not None else formatted_host
        path_val = parsed.path or ""
        query_val = f"?{parsed.query}" if parsed.query else ""
        canonical = f"{scheme}://{netloc}{path_val}{query_val}"
        query_keys = sorted({k for k, _ in parse_qsl(parsed.query, keep_blank_values=True) if k})

        ind_type = "tcp_endpoint" if scheme == "tcp" else f"{scheme}_url"
        results.append(
            _build_endpoint_record(
                indicator=canonical,
                raw_example=raw_url,
                indicator_type=ind_type,
                scheme=scheme,
                host=host,
                port=port,
                path=path_val if path_val else None,
                query_keys=query_keys,
            )
        )
        occupied.append((start, end))

    # 2. Explicit tcp:host:port notation
    for match in _INFRA_TCP_COLON_RE.finditer(text):
        start, end = match.span()
        if _overlaps(start, end):
            continue
        host = match.group("host").strip("[]")
        port = int(match.group("port"))
        if not _is_valid_port(port):
            continue
        if not (_is_valid_ip_literal(host) or _is_valid_domain_candidate(host, package_name)):
            continue
        canonical = f"tcp://{_format_host_for_url(host)}:{port}"
        results.append(
            _build_endpoint_record(
                indicator=canonical,
                raw_example=match.group(0),
                indicator_type="tcp_endpoint",
                scheme="tcp",
                host=host,
                port=port,
                path=None,
                query_keys=[],
            )
        )
        occupied.append((start, end))

    # 3. Explicit host:port (IPv4:port, [IPv6]:port, domain:port)
    for match in _INFRA_HOST_PORT_RE.finditer(text):
        start, end = match.span()
        if _overlaps(start, end):
            continue
        host = match.group("host").strip("[]")
        port = int(match.group("port"))
        if not _is_valid_port(port):
            continue
        is_ip = _is_valid_ip_literal(host)
        if not (is_ip or _is_valid_domain_candidate(host, package_name)):
            continue
        canonical = f"{_format_host_for_url(host)}:{port}"
        results.append(
            _build_endpoint_record(
                indicator=canonical,
                raw_example=match.group(0),
                indicator_type="host_port",
                scheme=None,
                host=host,
                port=port,
                path=None,
                query_keys=[],
            )
        )
        occupied.append((start, end))

    # 4. Bare IPv4 addresses (skipping obvious version-prefixed literals)
    for match in _INFRA_IPV4_RE.finditer(text):
        start, end = match.span(1)
        if _overlaps(start, end):
            continue
        candidate = match.group(1)
        prefix = text[max(0, start - 16):start]
        if _INFRA_VERSION_PREFIX_RE.search(prefix):
            continue
        try:
            addr = ipaddress.IPv4Address(candidate)
        except ValueError:
            continue
        canonical = str(addr)
        results.append(
            _build_endpoint_record(
                indicator=canonical,
                raw_example=candidate,
                indicator_type="ipv4_address",
                scheme=None,
                host=canonical,
                port=None,
                path=None,
                query_keys=[],
            )
        )
        occupied.append((start, end))

    # 5. Standalone domains / hostnames
    for match in _INFRA_DOMAIN_RE.finditer(text):
        start, end = match.span(1)
        if _overlaps(start, end):
            continue
        candidate = match.group(1).strip(".")
        if not _is_valid_domain_candidate(candidate, package_name):
            continue
        canonical = candidate.lower()
        results.append(
            _build_endpoint_record(
                indicator=canonical,
                raw_example=candidate,
                indicator_type="domain",
                scheme=None,
                host=canonical,
                port=None,
                path=None,
                query_keys=[],
            )
        )
        occupied.append((start, end))

    return results


def _decode_text_bytes_safely(raw_bytes: bytes) -> str | None:
    if not raw_bytes:
        return None
    sample = raw_bytes[:_INFRA_MAX_TEXT_READ_BYTES]
    if b"\x00" in sample[:4096]:
        return None
    return sample.decode("utf-8", errors="ignore")


def _extract_strings_from_arsc_obj(arsc_obj) -> list[str]:
    found: list[str] = []

    def _walk_values(node) -> None:
        if isinstance(node, str):
            found.append(node)
        elif isinstance(node, dict):
            for val in node.values():
                _walk_values(val)
        elif isinstance(node, (list, tuple, set)):
            for val in node:
                _walk_values(val)

    if hasattr(arsc_obj, "get_resolved_strings") and callable(arsc_obj.get_resolved_strings):
        try:
            _walk_values(arsc_obj.get_resolved_strings())
        except Exception:
            pass

    pool = getattr(arsc_obj, "stringpool_main", None)
    if pool is not None:
        try:
            for item in pool:
                s = item.decode("utf-8", errors="ignore") if isinstance(item, bytes) else str(item)
                if s:
                    found.append(s)
        except TypeError:
            try:
                count = int(getattr(pool, "string_count", 0) or len(pool))
                for idx in range(count):
                    s = pool.get_string(idx)
                    if isinstance(s, bytes):
                        s = s.decode("utf-8", errors="ignore")
                    if isinstance(s, str) and s:
                        found.append(s)
            except Exception:
                pass
        except Exception:
            pass

    if not found and hasattr(arsc_obj, "get_string_resources") and callable(arsc_obj.get_string_resources):
        try:
            res_bytes = arsc_obj.get_string_resources()
            if isinstance(res_bytes, bytes):
                found.append(res_bytes.decode("utf-8", errors="ignore"))
            elif isinstance(res_bytes, str):
                found.append(res_bytes)
        except Exception:
            pass

    return found


def _decode_xml_entry(raw_bytes: bytes) -> str | None:
    if not raw_bytes:
        return None
    # Binary AXML magic header: 0x0003 (RES_XML_TYPE), 0x0008 (header size)
    if raw_bytes.startswith(b"\x03\x00\x08\x00"):
        try:
            from androguard.core.axml import AXMLPrinter
            xml_out = AXMLPrinter(raw_bytes).get_xml()
            if isinstance(xml_out, bytes):
                return xml_out.decode("utf-8", errors="ignore")
            return str(xml_out)
        except Exception:
            return None
    return _decode_text_bytes_safely(raw_bytes)


def _classify_networking_api(inv: dict) -> str | None:
    if inv.get("is_java_networking"):
        return "java_networking_api"
    target_class = str(inv.get("target_class") or "")
    target_method = str(inv.get("target_method") or "")
    if any(target_class.startswith(prefix) for prefix in _INFRA_EXTRA_NET_CLASS_PREFIXES):
        return "http_or_socket_client_api"
    if target_class == "android.webkit.WebView" and target_method in _INFRA_WEBVIEW_NET_METHODS:
        return "webview_load_api"
    return None


def analyze_c2_infrastructure(
    apk: APK,
    *,
    package_name: str | None = None,
    permissions: list[str] | None = None,
    dex_invocations: dict | None = None,
    behaviour_report: dict | None = None,
    certificate_analysis: dict | None = None,
) -> dict:
    """
    Isolated static C2 / infrastructure evidence layer.
    Separates (A) Observed Indicators with source provenance & IP scope,
    (B) Correlated Static Evidence (same-method/class only, no invented data flow),
    and (C) Neutral Investigative Hypothesis Tiers without declaring confirmed C2.
    """
    errors: list[str] = []

    if package_name is None:
        try:
            package_name = apk.get_package() or None
        except Exception as exc:
            errors.append(f"get_package() failed: {exc}")
            package_name = None

    if permissions is None:
        try:
            permissions = list(apk.get_permissions() or [])
        except Exception as exc:
            errors.append(f"get_permissions() failed: {exc}")
            permissions = []

    if dex_invocations is None:
        try:
            dex_invocations = extract_dex_method_invocations(apk)
        except Exception as exc:
            errors.append(f"extract_dex_method_invocations() failed: {exc}")
            dex_invocations = {"dex_files": []}

    if behaviour_report is None:
        try:
            behaviour_report = run_behaviour_detection(dex_invocations, permissions)
        except Exception as exc:
            errors.append(f"run_behaviour_detection() failed: {exc}")
            behaviour_report = {"rules": []}

    if certificate_analysis is None:
        try:
            certificate_analysis = extract_apk_certificates(apk)
        except Exception as exc:
            errors.append(f"extract_apk_certificates() failed: {exc}")
            certificate_analysis = {"signing_schemes": {}, "certificates": []}

    # Index existing BD-001 / BD-002 findings by (dex, class, method) and (dex, class)
    method_behaviour_map: dict[tuple[str, str, str], list[dict]] = {}
    class_behaviour_map: dict[tuple[str, str], list[dict]] = {}
    for rule in behaviour_report.get("rules", []) or []:
        rule_id = rule.get("rule_id")
        rule_name = rule.get("rule_name")
        for finding in rule.get("findings", []) or []:
            dex_n = str(finding.get("dex_name") or "")
            c_cls = str(finding.get("caller_class") or "")
            c_mth = str(finding.get("caller_method") or "")
            entry = {"rule_id": rule_id, "rule_name": rule_name}
            method_behaviour_map.setdefault((dex_n, c_cls, c_mth), []).append(entry)
            class_behaviour_map.setdefault((dex_n, c_cls), []).append(entry)

    # Deduplicated indicator store & correlation store
    indicators_by_key: dict[str, dict] = {}
    sources_seen: dict[str, set[tuple[str, str, str]]] = {}
    method_corr_map: dict[str, dict[tuple[str, str, str], dict]] = {}
    dex_method_indicators: dict[tuple[str, str], bool] = {}

    def _register_indicator(
        record: dict,
        source_type: str,
        source_path: str,
        location_context: str,
    ) -> str:
        key = record["indicator"]
        if key not in indicators_by_key:
            item = dict(record)
            item["sources"] = []
            indicators_by_key[key] = item
            sources_seen[key] = set()
        sig = (source_type, source_path, location_context)
        if sig not in sources_seen[key]:
            sources_seen[key].add(sig)
            indicators_by_key[key]["sources"].append(
                {
                    "source_type": source_type,
                    "source_path": source_path,
                    "location_context": location_context,
                }
            )
        return key

    # 1. DEX method-level const-string literals (direct class/method provenance)
    for dex_entry in dex_invocations.get("dex_files", []) or []:
        dex_name = str(dex_entry.get("name") or "classes.dex")
        for caller in dex_entry.get("callers", []) or []:
            caller_class = str(caller.get("caller_class") or "")
            caller_method = str(caller.get("caller_method") or "")
            loc_ctx = f"{caller_class} -> {caller_method}"

            net_apis: list[dict] = []
            for inv in caller.get("invocations", []) or []:
                api_kind = _classify_networking_api(inv)
                if api_kind is not None:
                    net_apis.append(
                        {
                            "target_class": inv.get("target_class"),
                            "target_method": inv.get("target_method"),
                            "target_descriptor": inv.get("target_descriptor"),
                            "count": inv.get("count", 1),
                            "classification": api_kind,
                        }
                    )

            for s_lit in caller.get("strings", []) or []:
                for rec in _extract_endpoints_from_string(s_lit, package_name):
                    ind_key = _register_indicator(rec, "dex_string", dex_name, loc_ctx)
                    dex_method_indicators[(dex_name, ind_key)] = True
                    m_key = (dex_name, caller_class, caller_method)
                    same_m_beh = [
                        {**b, "scope": "same_method"}
                        for b in method_behaviour_map.get(m_key, [])
                    ]
                    same_m_ids = {b["rule_id"] for b in same_m_beh}
                    same_c_beh = []
                    seen_c_ids = set(same_m_ids)
                    for b in class_behaviour_map.get((dex_name, caller_class), []):
                        if b["rule_id"] not in seen_c_ids:
                            seen_c_ids.add(b["rule_id"])
                            same_c_beh.append({**b, "scope": "same_class"})

                    method_corr_map.setdefault(ind_key, {})[m_key] = {
                        "dex_name": dex_name,
                        "caller_class": caller_class,
                        "caller_method": caller_method,
                        "match_basis": "dex_const_string_in_method",
                        "networking_api_references": net_apis,
                        "same_method_behaviour_indicators": same_m_beh,
                        "same_class_behaviour_indicators": same_c_beh,
                    }

    
    # 2. DEX string pools (only adds pool provenance when not already matched to a method)
    dex_blobs_info, dex_enum_err = _collect_dex_blobs(apk)
    if dex_enum_err:
        errors.append(f"DEX string pool fallback unavailable: {dex_enum_err}")
    for d_name, blob, read_err in dex_blobs_info:
        if read_err or not blob or DEX is None:
            continue
        try:
            parsed_dex = DEX(blob)
            for pool_str in parsed_dex.get_strings() or []:
                for rec in _extract_endpoints_from_string(pool_str, package_name):
                    if not dex_method_indicators.get((d_name, rec["indicator"]), False):
                        _register_indicator(rec, "dex_string", d_name, "dex_string_pool")
        except Exception as exc:
            errors.append(f"DEX pool scan failed for '{d_name}': {exc}")

    # 3. AndroidManifest.xml (XML provenance)
    try:
        manifest_raw = apk.get_file("AndroidManifest.xml")
        manifest_xml = _decode_xml_entry(manifest_raw) if manifest_raw else None
        if manifest_xml:
            for rec in _extract_endpoints_from_string(manifest_xml, package_name):
                _register_indicator(rec, "xml", "AndroidManifest.xml", "manifest_xml")
    except Exception as exc:
        errors.append(f"AndroidManifest.xml scan failed: {exc}")

    # 4. resources.arsc (Resource provenance)
    try:
        if hasattr(apk, "get_android_resources") and callable(apk.get_android_resources):
            arsc_obj = apk.get_android_resources()
            if arsc_obj is not None:
                for res_str in _extract_strings_from_arsc_obj(arsc_obj):
                    for rec in _extract_endpoints_from_string(res_str, package_name):
                        _register_indicator(rec, "resource", "resources.arsc", "arsc_string_resource")
    except Exception as exc:
        errors.append(f"resources.arsc scan failed: {exc}")

    # 5. Packaged XML, assets, and other readable text files
    try:
        apk_files = list(apk.get_files() or [])
    except Exception as exc:
        errors.append(f"get_files() failed: {exc}")
        apk_files = []

    for entry_path in apk_files:
        if not isinstance(entry_path, str):
            continue
        low_path = entry_path.lower()
        if entry_path in ("AndroidManifest.xml", "resources.arsc"):
            continue
        if low_path.startswith("meta-inf/") or low_path.endswith(_INFRA_BINARY_EXTENSIONS):
            continue

        try:
            raw_data = apk.get_file(entry_path)
        except Exception:
            continue
        if not raw_data:
            continue

        if low_path.endswith(".xml"):
            xml_text = _decode_xml_entry(raw_data)
            if xml_text:
                loc = "res_xml" if low_path.startswith("res/") else "xml_file"
                for rec in _extract_endpoints_from_string(xml_text, package_name):
                    _register_indicator(rec, "xml", entry_path, loc)
        elif low_path.startswith("assets/"):
            asset_text = _decode_text_bytes_safely(raw_data)
            if asset_text:
                for rec in _extract_endpoints_from_string(asset_text, package_name):
                    _register_indicator(rec, "asset", entry_path, "asset_file")
        elif low_path.endswith(_INFRA_OTHER_TEXT_EXTENSIONS):
            other_text = _decode_text_bytes_safely(raw_data)
            if other_text:
                for rec in _extract_endpoints_from_string(other_text, package_name):
                    _register_indicator(rec, "other", entry_path, "text_entry")

    # APK-level permissions & certificate identity context (NOT remote TLS cert)
    unique_perms = sorted({p for p in permissions if isinstance(p, str) and p})
    relevant_perms = [
        p for p in unique_perms
        if p in (
            "android.permission.INTERNET",
            "android.permission.ACCESS_NETWORK_STATE",
            "android.permission.CHANGE_NETWORK_STATE",
        )
    ]
    internet_declared = "android.permission.INTERNET" in unique_perms

    cert_schemes = certificate_analysis.get("signing_schemes", {}) or {}
    cert_summaries = [
        {
            "sha256_fingerprint": c.get("sha256_fingerprint"),
            "subject": c.get("subject"),
            "is_self_issued": c.get("is_self_issued"),
            "serial_number_hex": c.get("serial_number_hex"),
        }
        for c in (certificate_analysis.get("certificates", []) or [])
    ]
    apk_cert_context = {
        "role_note": (
            "APK signing certificate represents APK-level signing identity / cross-sample pivot "
            "context only; it is NOT the remote endpoint TLS/SSL server certificate."
        ),
        "is_signed": cert_schemes.get("is_signed"),
        "certificate_count": len(cert_summaries),
        "certificates": cert_summaries,
    }

    # Build deterministic ordered A / B / C sections
    observed_indicators: list[dict] = []
    correlated_static_evidence: list[dict] = []
    tier_items = {
        "tier_3_multi_indicator_review_candidate": [],
        "tier_2_method_network_api_colocation": [],
        "tier_1_standalone_indicator": [],
    }
    counts_by_type: dict[str, int] = {}
    counts_by_scope: dict[str, int] = {}
    correlated_count = 0

    for idx, ind_key in enumerate(sorted(indicators_by_key.keys()), start=1):
        ind_id = f"INF-{idx:03d}"
        item = dict(indicators_by_key[ind_key])
        item["indicator_id"] = ind_id
        item["sources"] = sorted(
            item["sources"],
            key=lambda s: (s["source_type"], s["source_path"], s["location_context"]),
        )
        item["source_count"] = len(item["sources"])
        observed_indicators.append(item)

        t_name = item["indicator_type"]
        counts_by_type[t_name] = counts_by_type.get(t_name, 0) + 1
        s_name = item["ip_scope"]
        counts_by_scope[s_name] = counts_by_scope.get(s_name, 0) + 1

        method_corrs = sorted(
            method_corr_map.get(ind_key, {}).values(),
            key=lambda m: (m["dex_name"], m["caller_class"], m["caller_method"]),
        )
        has_net_api = any(bool(mc["networking_api_references"]) for mc in method_corrs)
        has_beh_overlap = any(
            bool(mc["same_method_behaviour_indicators"] or mc["same_class_behaviour_indicators"])
            for mc in method_corrs
        )
        if method_corrs:
            correlated_count += 1

        correlated_static_evidence.append(
            {
                "indicator_id": ind_id,
                "indicator": ind_key,
                "method_correlations": method_corrs,
                "relevant_permissions": relevant_perms,
                "has_networking_api_colocation": has_net_api,
                "has_behaviour_rule_overlap": has_beh_overlap,
                "apk_certificate_context": apk_cert_context,
            }
        )

        # Neutral evidence-based hypothesis grouping (no C2 / malware verdicts)
        supporting: list[str] = [
            f"Statically observed {item['indicator_type']} across {item['source_count']} source location(s)."
        ]
        limitations: list[str] = [
            "Static string presence does not prove runtime network connection or C2 role.",
            "No live DNS, WHOIS, TLS, threat-intelligence, or dynamic traffic check was performed.",
        ]

        if item["ip_scope"] in ("loopback", "private", "link_local", "unspecified"):
            limitations.append(
                f"IP scope is '{item['ip_scope']}' (non-global/local address space; common in testing or local services)."
            )
        if not internet_declared:
            limitations.append("android.permission.INTERNET is not declared in AndroidManifest.xml.")

        extra_context_clues: list[str] = []
        if has_net_api:
            supporting.append("Co-located in the same DEX method as one or more networking API references.")
            limitations.append("Same-method co-location does not prove register-level data flow from the string to the API argument.")
            if internet_declared:
                supporting.append("android.permission.INTERNET is declared in AndroidManifest.xml (capability context only).")
            has_same_method_beh = any(
                bool(mc.get("same_method_behaviour_indicators"))
                for mc in method_corrs
            )
            if has_same_method_beh:
                extra_context_clues.append("Same-method overlap with existing BD-001/BD-002 behaviour indicators.")
            if item["is_non_standard_port"] is True and item["port"] is not None:
                extra_context_clues.append(f"Explicit non-standard port observed ({item['port']}).")
            if item["ip_scope"] in ("public", "reserved"):
                extra_context_clues.append(
                    f"Direct IP endpoint in '{item['ip_scope']}' scope"
                    + (f" ({item['ip_scope_detail']})." if item.get("ip_scope_detail") else ".")
                )
            if item["scheme"] in ("ws", "wss", "tcp", "ftp"):
                extra_context_clues.append(f"Non-HTTP transport scheme observed ('{item['scheme']}').")
            if item["is_onion_domain"]:
                extra_context_clues.append("Domain uses '.onion' suffix.")

            if extra_context_clues:
                supporting.extend(extra_context_clues)
                tier_key = "tier_3_multi_indicator_review_candidate"
            else:
                tier_key = "tier_2_method_network_api_colocation"
        else:
            if method_corrs:
                supporting.append("Present as a DEX const-string in a method with no detected networking API call.")
            else:
                supporting.append("No direct DEX method-level string/API correlation established.")
            tier_key = "tier_1_standalone_indicator"

        tier_items[tier_key].append(
            {
                "indicator_id": ind_id,
                "indicator": ind_key,
                "supporting_evidence": supporting,
                "limitations": limitations,
            }
        )

    tiers = [
        {
            "tier_id": "tier_3_multi_indicator_review_candidate",
            "tier_label": "Multi-Indicator Review Candidate (Unconfirmed Static Hypothesis)",
            "description": (
                "Endpoint string co-located with a networking API in the same method plus at least "
                "one additional static contextual clue (behaviour overlap, non-standard port, "
                "public/reserved direct IP, non-HTTP scheme, or .onion domain). Not confirmed C2."
            ),
            "indicator_count": len(tier_items["tier_3_multi_indicator_review_candidate"]),
            "items": tier_items["tier_3_multi_indicator_review_candidate"],
        },
        {
            "tier_id": "tier_2_method_network_api_colocation",
            "tier_label": "Endpoint + Networking API Co-location (Unconfirmed Static Hypothesis)",
            "description": (
                "Endpoint string appears in the same DEX method as a networking API reference, "
                "without additional converging C2-relevant static context. Not confirmed C2."
            ),
            "indicator_count": len(tier_items["tier_2_method_network_api_colocation"]),
            "items": tier_items["tier_2_method_network_api_colocation"],
        },
        {
            "tier_id": "tier_1_standalone_indicator",
            "tier_label": "Standalone Static Indicator Only",
            "description": (
                "Static endpoint string observed without same-method networking API correlation. "
                "Insufficient evidence to hypothesize active communication or C2 role."
            ),
            "indicator_count": len(tier_items["tier_1_standalone_indicator"]),
            "items": tier_items["tier_1_standalone_indicator"],
        },
    ]

    return {
        "summary": {
            "total_observed_indicators": len(observed_indicators),
            "indicator_counts_by_type": counts_by_type,
            "indicator_counts_by_ip_scope": counts_by_scope,
            "correlated_indicators_count": correlated_count,
            "internet_permission_declared": internet_declared,
            "hypothesis_tier_counts": {
                k: len(v) for k, v in tier_items.items()
            },
        },
        "observed_indicators": observed_indicators,
        "correlated_static_evidence": correlated_static_evidence,
        "investigative_hypothesis_tiers": tiers,
        "apk_context": {
            "relevant_permissions": relevant_perms,
            "apk_certificate_context": apk_cert_context,
        },
        "disclaimers": {
            "static_only": (
                "All endpoints, provenance tags, and correlations are extracted statically from APK "
                "contents; static presence does not prove runtime execution, register-level data flow, "
                "or live network communication."
            ),
            "no_c2_confirmation": (
                "No URL, IP, domain, port, or networking API reference confirms command-and-control "
                "(C2) infrastructure or malicious intent without independent runtime and threat context."
            ),
            "certificate_boundary": (
                "APK signing certificates identify the APK signature block only and are NOT remote "
                "server TLS/SSL certificates."
            ),
            "blind_spots": (
                "Dynamically constructed strings, encrypted/obfuscated configs, Base64-encoded "
                "endpoints, DNS-over-HTTPS, DGAs, native (.so) libraries, and WebView JavaScript "
                "are outside this static string layer."
            ),
        },
        "error": "; ".join(errors) if errors else None,
    }


def print_infrastructure_analysis(infra_report: dict) -> None:
    print("\n=== C2 & Infrastructure Analysis (Static) ===")
    disclaimers = infra_report.get("disclaimers", {})
    print(f"Note: {disclaimers.get('no_c2_confirmation', '')}")

    summary = infra_report.get("summary", {})
    print(
        f"Observed Indicators: {summary.get('total_observed_indicators', 0)} | "
        f"Method-Correlated: {summary.get('correlated_indicators_count', 0)} | "
        f"INTERNET Permission: {summary.get('internet_permission_declared', False)}"
    )

    if infra_report.get("error"):
        print(f"  [Infrastructure Warning/Error] {infra_report['error']}")

    observed = infra_report.get("observed_indicators", [])
    if not observed:
        print("  No static endpoint indicators observed.")
        return

    print("\nObserved Indicators:")
    for item in observed:
        port_part = f", port={item['port']}" if item.get("port") is not None else ""
        scope_part = f", ip_scope={item['ip_scope']}" if item.get("ip_scope") != "not_applicable" else ""
        srcs = ", ".join(f"{s['source_type']}:{s['source_path']}" for s in item.get("sources", []))
        print(
            f"  - [{item['indicator_id']}] {item['indicator']} "
            f"(type={item['indicator_type']}{port_part}{scope_part}) | Sources: {srcs}"
        )

    print("\nInvestigative Hypothesis Tiers (Neutral Static Grouping):")
    for tier in infra_report.get("investigative_hypothesis_tiers", []):
        print(f"  [{tier['tier_label']}] ({tier['indicator_count']})")
        for entry in tier.get("items", []):
            print(f"    - {entry['indicator_id']} {entry['indicator']}")
def collect_apk_strings(apk: APK) -> list[str]:
    collected: list[str] = []

    # 1. Inspect DEX bytecode string pools (classes.dex, classes2.dex, ...)
    try:
        for dex_bytes in apk.get_all_dex():
            if not dex_bytes:
                continue
            if DEX is not None:
                try:
                    dex = DEX(dex_bytes)
                    collected.extend(s for s in dex.get_strings() if isinstance(s, str))
                    continue
                except Exception:
                    pass
            # Fallback to printable ASCII extraction if DEX parsing fails
            collected.extend(
                m.decode("ascii", errors="ignore")
                for m in ASCII_STRING_PATTERN.findall(dex_bytes)
            )
    except Exception:
        pass

    # 2. Inspect compiled resource table (resources.arsc)
    try:
        arsc = apk.get_android_resources()
        if arsc is not None:
            resolved = arsc.get_resolved_strings()
            for pkg_configs in resolved.values():
                for res_entries in pkg_configs.values():
                    for val in res_entries.values():
                        if isinstance(val, str):
                            collected.append(val)
    except Exception:
        pass

    # 3. Inspect packaged files: AndroidManifest.xml, res/, and assets/
    try:
        packaged_files = apk.get_files() or []
    except Exception:
        packaged_files = []

    for filename in packaged_files:
        lower_name = filename.lower()
        is_manifest = filename == "AndroidManifest.xml"
        is_resource = lower_name.startswith("res/")
        is_asset = lower_name.startswith("assets/")
        has_text_ext = Path(lower_name).suffix in TEXT_ASSET_EXTENSIONS

        if not (is_manifest or is_resource or is_asset or has_text_ext):
            continue

        try:
            raw_bytes = apk.get_file(filename)
        except Exception:
            continue

        if not raw_bytes:
            continue

        # Decode Android binary XML (AndroidManifest.xml and compiled res/*.xml)
        if lower_name.endswith(".xml") and raw_bytes.startswith(b"\x03\x00") and AXMLPrinter is not None:
            try:
                xml_bytes = AXMLPrinter(raw_bytes).get_xml()
                if xml_bytes:
                    collected.append(xml_bytes.decode("utf-8", errors="ignore"))
                    continue
            except Exception:
                pass

        # Decode plain text resources/assets
        if has_text_ext or is_asset or lower_name.startswith("res/raw/"):
            try:
                collected.append(raw_bytes.decode("utf-8", errors="ignore"))
            except Exception:
                pass

    return collected


def is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_xml_namespace_url(url: str) -> bool:
    normalized = url.strip().lower()
    if normalized in {"http://schemas.android.com", "https://schemas.android.com"}:
        return True
    return normalized.startswith(IGNORED_XML_NAMESPACE_PREFIXES)


def is_valid_standalone_domain(candidate: str, package_name: str) -> bool:
    domain = candidate.lower().rstrip(".")
    if len(domain) > 253 or "." not in domain:
        return False
    if package_name and domain == package_name.lower():
        return False
    if domain in IGNORED_STANDALONE_DOMAINS or domain.endswith(".schemas.android.com"):
        return False
    if domain.startswith(IGNORED_DOMAIN_PREFIXES):
        return False

    tld = domain.rsplit(".", 1)[-1]
    return tld in COMMON_TLDS


def extract_network_indicators(strings: list[str], package_name: str) -> dict[str, list[str]]:
    http_urls: set[str] = set()
    ip_urls: set[str] = set()
    url_hosts: set[str] = set()
    domain_candidates: set[str] = set()

    for text in strings:
        if not text or "." not in text:
            continue

        # Extract HTTP/HTTPS URLs (both domain-based and IP-based)
        for raw_url in URL_PATTERN.findall(text):
            cleaned_url = raw_url.rstrip(".,;:!?)]}\"'")
            if is_xml_namespace_url(cleaned_url):
                continue

            try:
                parsed = urlparse(cleaned_url)
                host = parsed.hostname
            except ValueError:
                continue

            if not host:
                continue

            url_hosts.add(host.lower())
            if is_ip_address(host):
                ip_urls.add(cleaned_url)
            else:
                http_urls.add(cleaned_url)

        # Extract standalone domain-like strings
        for match in DOMAIN_PATTERN.findall(text):
            if is_valid_standalone_domain(match, package_name):
                domain_candidates.add(match.lower())

    standalone_domains = sorted(d for d in domain_candidates if d not in url_hosts)

    return {
        "http_urls": sorted(http_urls),
        "ip_urls": sorted(ip_urls),
        "standalone_domains": standalone_domains,
    }


def print_manifest_components(manifest_analysis: dict) -> None:
    target_sdk = manifest_analysis["target_sdk"]
    components = manifest_analysis["components"]

    print("\n=== Android Manifest Component Analysis ===")
    print(f"Target SDK (Declared): {target_sdk if target_sdk is not None else 'Not declared'}")

    for comp_type, label, _ in COMPONENT_SPECS:
        entries = components.get(comp_type, [])
        print(f"\n{label} ({len(entries)}):")
        if not entries:
            print("  None declared")
            continue

        for entry in entries:
            print(f"  - {entry['name']}")
            print(f"    Exported      : {entry['exported']}")
            intent_filters = entry["intent_filters"]
            if not intent_filters:
                print("    Intent Filters: None declared")
                continue

            print(f"    Intent Filters ({len(intent_filters)}):")
            for idx, flt in enumerate(intent_filters, start=1):
                print(f"      [Filter {idx}]")
                if flt["actions"]:
                    print(f"        Actions   : {', '.join(flt['actions'])}")
                if flt["categories"]:
                    print(f"        Categories: {', '.join(flt['categories'])}")
                if flt["data"]:
                    for data_item in flt["data"]:
                        print(f"        Data      : {data_item}")
                if not (flt["actions"] or flt["categories"] or flt["data"]):
                    print("        (Empty intent-filter)")


def print_dex_inventory(dex_inventory: dict) -> None:
    print("\n=== DEX Static Inventory ===")
    print(f"Total DEX Files : {dex_inventory['total_dex_files']}")
    print(f"Total Classes   : {dex_inventory['total_classes']}")
    print(f"Total Methods   : {dex_inventory['total_methods']}")

    if dex_inventory.get("error"):
        print(f"  [Error] {dex_inventory['error']}")
        return

    dex_files = dex_inventory.get("dex_files", [])
    if not dex_files:
        print("  No DEX files found in APK.")
        return

    for idx, dex_entry in enumerate(dex_files, start=1):
        print(
            f"\n[DEX {idx}] {dex_entry['name']} "
            f"(Classes: {dex_entry['class_count']}, Methods: {dex_entry['method_count']})"
        )
        if dex_entry.get("error"):
            print(f"  [Error] {dex_entry['error']}")
            continue

        classes = dex_entry.get("classes", [])
        if not classes:
            print("  No defined classes found.")
            continue

        for cls in classes:
            methods = cls.get("methods", [])
            print(f"  - {cls['name']} (Methods: {len(methods)})")
            if methods:
                for method_sig in methods:
                    print(f"      * {method_sig}")
            else:
                print("      * None defined")


def _format_target_signature(inv: dict) -> str:
    sig = f"{inv['target_class']}.{inv['target_method']}{inv['target_descriptor']}"
    if inv["count"] > 1:
        return f"{sig} (x{inv['count']})"
    return sig


def _format_string_literal(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\")
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def _format_api_tags(inv: dict) -> str:
    tags: list[str] = []
    if inv.get("is_java_networking"):
        tags.append("Java Networking")
    if inv.get("is_android_framework"):
        tags.append("Android Framework")
    if inv.get("is_system_runtime"):
        tags.append("System/Runtime API")
    return f" [{' | '.join(tags)}]" if tags else ""


def print_dex_method_invocations(invocation_analysis: dict) -> None:
    print("\n=== DEX Method Invocation Analysis ===")
    print("Note: Extracted statically from DEX bytecode; presence of a reference does not confirm runtime execution.")
    print(f"Total Invocations (Raw)         : {invocation_analysis['total_raw_invocations']}")
    print(f"Unique Caller -> Callee Edges   : {invocation_analysis['unique_call_edges']}")
    print(f"Methods Containing Invocations  : {invocation_analysis['methods_with_invocations']}")
    print(
        f"Android Framework API References: {invocation_analysis['android_framework_unique']} unique "
        f"({invocation_analysis['android_framework_raw']} total calls)"
    )
    print(
        f"Java Networking API References  : {invocation_analysis['java_networking_unique']} unique "
        f"({invocation_analysis['java_networking_raw']} total calls)"
    )

    if invocation_analysis.get("error"):
        print(f"  [Error] {invocation_analysis['error']}")
        return

    dex_files = invocation_analysis.get("dex_files", [])
    if not dex_files:
        print("  No DEX files available for invocation analysis.")
        return

    java_net_callers: list[tuple[str, str, list[dict]]] = []
    android_fw_callers: list[tuple[str, str, list[dict]]] = []

    for dex_entry in dex_files:
        for caller in dex_entry.get("callers", []):
            invocations = caller.get("invocations", [])
            if not invocations:
                continue
            net_hits = [inv for inv in invocations if inv["is_java_networking"]]
            if net_hits:
                java_net_callers.append((caller["caller_class"], caller["caller_method"], net_hits))

            fw_hits = [inv for inv in invocations if inv["is_android_framework"]]
            if fw_hits:
                android_fw_callers.append((caller["caller_class"], caller["caller_method"], fw_hits))

    print(f"\nJava Networking API Invocations ({invocation_analysis['java_networking_unique']}):")
    if java_net_callers:
        for caller_cls, caller_mth, hits in java_net_callers:
            print(f"  - {caller_cls} -> {caller_mth}")
            for inv in hits:
                print(f"      -> {_format_target_signature(inv)}")
    else:
        print("  None found")

    print(f"\nAndroid Framework API Invocations ({invocation_analysis['android_framework_unique']}):")
    if android_fw_callers:
        for caller_cls, caller_mth, hits in android_fw_callers:
            print(f"  - {caller_cls} -> {caller_mth}")
            for inv in hits:
                print(f"      -> {_format_target_signature(inv)}")
    else:
        print("  None found")

    print("\nAll Method Invocations by Caller:")
    for idx, dex_entry in enumerate(dex_files, start=1):
        print(
            f"\n[DEX {idx}] {dex_entry['name']} "
            f"(Unique Edges: {dex_entry['unique_edges']}, Raw Calls: {dex_entry['raw_invocations']})"
        )
        if dex_entry.get("error"):
            print(f"  [Error] {dex_entry['error']}")
            continue

        callers = [c for c in dex_entry.get("callers", []) if c.get("invocations")]
        if not callers:
            print("  No method invocations found.")
            continue

        for caller in callers:
            print(f"  - {caller['caller_class']} -> {caller['caller_method']}")
            for inv in caller["invocations"]:
                tags: list[str] = []
                if inv["is_android_framework"]:
                    tags.append("Android Framework")
                if inv["is_java_networking"]:
                    tags.append("Java Networking")
                tag_suffix = f" [{' | '.join(tags)}]" if tags else ""
                print(f"      -> {_format_target_signature(inv)}{tag_suffix}")


def print_method_evidence_correlation(invocation_analysis: dict) -> None:
    print("\n=== Method-Level Evidence Correlation ===")
    print(
        "Note: Shows string literals, framework field reads, and API references co-located "
        "in the same method body; static co-location does not confirm argument flow or runtime execution."
    )
    print(f"Methods Containing String Literals : {invocation_analysis.get('methods_with_strings', 0)}")
    print(f"Methods Containing Field Reads     : {invocation_analysis.get('methods_with_field_reads', 0)}")
    print(f"Correlated Methods (Notable APIs)  : {invocation_analysis.get('correlated_methods_count', 0)}")

    if invocation_analysis.get("error"):
        print(f"  [Error] {invocation_analysis['error']}")
        return

    dex_files = invocation_analysis.get("dex_files", [])
    if not dex_files:
        print("  No DEX files available for correlation.")
        return

    any_correlated = False
    for idx, dex_entry in enumerate(dex_files, start=1):
        correlated_callers: list[tuple[dict, list[dict], list[dict]]] = []
        for caller in dex_entry.get("callers", []):
            notable_apis = [inv for inv in caller.get("invocations", []) if _is_notable_api(inv)]
            strings = caller.get("strings", [])
            framework_fields = [
                fld for fld in caller.get("field_references", [])
                if fld.get("is_framework_field")
            ]
            if notable_apis and (strings or framework_fields):
                correlated_callers.append((caller, notable_apis, framework_fields))

        if not correlated_callers:
            continue

        any_correlated = True
        print(f"\n[DEX {idx}] {dex_entry['name']} (Correlated Methods: {len(correlated_callers)})")
        for caller, notable_apis, framework_fields in correlated_callers:
            print(f"  - {caller['caller_class']} -> {caller['caller_method']}")

            strings = caller.get("strings", [])
            print(f"    String Literals ({len(strings)}):")
            if strings:
                for lit in strings:
                    print(f"      * {_format_string_literal(lit)}")
            else:
                print("      * None")

            if framework_fields:
                print(f"    Framework/System Field Reads ({len(framework_fields)}):")
                for fld in framework_fields:
                    type_suffix = f" : {fld['field_type']}" if fld["field_type"] else ""
                    print(f"      * {fld['owner_class']}.{fld['field_name']}{type_suffix}")

            print(f"    Notable API References ({len(notable_apis)}):")
            for inv in notable_apis:
                print(f"      -> {_format_target_signature(inv)}{_format_api_tags(inv)}")

    if not any_correlated:
        print("  No methods found combining notable API references with inline strings or framework field reads.")


def print_behaviour_detections(behaviour_report: dict) -> None:
    print("\n=== Rule-Based Behaviour Detection ===")
    print(
        "Note: Rule matches represent static heuristic hypotheses derived from observed bytecode "
        "and manifest references. They do not confirm runtime execution, data exfiltration, or malicious/spyware intent."
    )
    print(f"Rules Evaluated : {behaviour_report.get('total_rules_evaluated', 0)}")
    print(f"Total Findings  : {behaviour_report.get('total_findings', 0)}")

    for rule in behaviour_report.get("rules", []):
        findings = rule.get("findings", [])
        print(f"\n[{rule['rule_id']}] {rule['rule_name']} (Findings: {len(findings)})")
        print(f"  Why Relevant: {rule['relevance']}")

        if rule.get("error"):
            print(f"  [Error] {rule['error']}")
            continue

        if not findings:
            print("  No matching methods or indicators observed.")
            continue

        for finding in findings:
            print(
                f"  - [{finding['dex_name']}] {finding['caller_class']} -> {finding['caller_method']}"
            )
            print(f"    Inferred Behaviour : {finding['inferred_behaviour']}")

            if "evidence_level" in finding:
                print(f"    Evidence Level     : {finding['evidence_level']}")

            if "evidence_categories_count" in finding:
                print(
                    f"    Evidence Breadth   : {finding['evidence_categories_count']} of 3 static categories matched"
                )

            if "matched_permissions" in finding:
                matched_perms = finding.get("matched_permissions", [])
                print(f"    Observed Supporting Permissions ({len(matched_perms)}):")
                if matched_perms:
                    for perm in matched_perms:
                        print(f"      * {perm}")
                else:
                    print("      * None declared")

            if "matched_strings" in finding:
                matched_strings = finding.get("matched_strings", [])
                print(f"    Observed Supporting Strings ({len(matched_strings)}):")
                if matched_strings:
                    for lit in matched_strings:
                        print(f"      * {_format_string_literal(lit)}")
                else:
                    print("      * None")

            matched_apis = finding.get("matched_apis", [])
            print(f"    Observed Supporting API References ({len(matched_apis)}):")
            if matched_apis:
                for inv in matched_apis:
                    print(f"      -> {_format_target_signature(inv)}{_format_api_tags(inv)}")
            else:
                print("      * None")

            if "matched_fields" in finding:
                matched_fields = finding.get("matched_fields", [])
                print(f"    Observed Supporting Field References ({len(matched_fields)}):")
                if matched_fields:
                    for fld in matched_fields:
                        type_suffix = f" : {fld['field_type']}" if fld["field_type"] else ""
                        print(f"      * {fld['owner_class']}.{fld['field_name']}{type_suffix}")
                else:
                    print("      * None")

def analyze_apk(apk_path: str) -> dict:
    """
    Programmatic static-analysis entry point returning JSON-safe structured data.
    Raises FileNotFoundError, OSError, or ValueError on invalid inputs instead of calling sys.exit().
    """
    path = Path(apk_path)

    if not path.is_file():
        raise FileNotFoundError(f"APK file not found: {path}")

    try:
        sha256_digest = calculate_sha256(path)
    except OSError as exc:
        raise OSError(f"Failed to read APK '{path}': {exc}") from exc

    try:
        apk = APK(str(path))
    except Exception as exc:
        raise ValueError(f"Failed to parse APK '{path}': {exc}") from exc

    try:
        packaged_files = apk.get_files() or []
    except Exception:
        packaged_files = []

    has_manifest = "AndroidManifest.xml" in packaged_files
    has_dex = any(isinstance(f, str) and f.lower().endswith(".dex") for f in packaged_files)
    if not (has_manifest or has_dex):
        raise ValueError(
            f"Invalid APK archive '{path}': missing AndroidManifest.xml and DEX bytecode."
        )

    package_name = apk.get_package() or "N/A"

    try:
        app_label = apk.get_app_name() or "N/A"
    except Exception:
        app_label = "N/A"

    raw_permissions = apk.get_permissions() or []
    unique_permissions = sorted({p for p in raw_permissions if isinstance(p, str) and p})

    manifest_analysis = extract_manifest_components(apk, package_name)
    certificate_analysis = extract_apk_certificates(apk)
    dex_inventory = extract_dex_inventory(apk)
    dex_invocations = extract_dex_method_invocations(apk)
    behaviour_report = run_behaviour_detection(dex_invocations, raw_permissions)
    extracted_strings = collect_apk_strings(apk)
    indicators = extract_network_indicators(extracted_strings, package_name)
    infrastructure_analysis = analyze_c2_infrastructure(
        apk,
        package_name=package_name,
        permissions=raw_permissions,
        dex_invocations=dex_invocations,
        behaviour_report=behaviour_report,
        certificate_analysis=certificate_analysis,
    )
    return {
        "metadata": {
            "file_name": path.name,
            "file_path": str(path),
            "sha256": sha256_digest,
            "package_name": package_name,
            "app_label": app_label,
        },
        "permissions": {
            "raw_count": len(raw_permissions),
            "unique_count": len(unique_permissions),
            "items": unique_permissions,
        },
        "manifest": manifest_analysis,
        "certificates": certificate_analysis,
        "dex_inventory": dex_inventory,
        "method_invocations": dex_invocations,
        "behaviour_detection": behaviour_report,
        "network_indicators": indicators,
        "infrastructure_analysis": infrastructure_analysis,
        "disclaimers": {
            "static_only": (
                "All findings are extracted statically from APK structure and DEX bytecode; "
                "static presence does not confirm runtime execution or register-level data flow."
            ),
            "no_malware_verdict": (
                "Behaviour detection rules surface heuristic static evidence indicators only and "
                "do not classify an application as spyware or malware."
            ),
        },
    }


def inspect_apk(apk_path: str) -> None:
    try:
        report = analyze_apk(apk_path)
    except (FileNotFoundError, OSError, ValueError) as exc:
        print(f"[Error] {exc}")
        sys.exit(1)

    meta = report["metadata"]
    perm_data = report["permissions"]
    manifest_analysis = report["manifest"]
    certificate_analysis = report["certificates"]
    dex_inventory = report["dex_inventory"]
    dex_invocations = report["method_invocations"]
    behaviour_report = report["behaviour_detection"]
    indicators = report["network_indicators"]
    infrastructure_analysis = report["infrastructure_analysis"]

    print("=== APK Inspection Report ===")
    print(f"File          : {meta['file_path']}")
    print(f"SHA-256       : {meta['sha256']}")
    print(f"Package Name  : {meta['package_name']}")
    print(f"App Label     : {meta['app_label']}")
    print(f"Permissions ({perm_data['raw_count']}):")

    if perm_data["items"]:
        for perm in perm_data["items"]:
            print(f"  - {perm}")
    else:
        print("  None declared")

    print_manifest_components(manifest_analysis)
    print_certificate_analysis(certificate_analysis)
    print_dex_inventory(dex_inventory)
    print_dex_method_invocations(dex_invocations)
    print_method_evidence_correlation(dex_invocations)
    print_behaviour_detections(behaviour_report)
    print_infrastructure_analysis(infrastructure_analysis)

    print("\n=== Statically Extracted Network Indicators ===")
    print("Note: Extracted statically from APK contents; not confirmed network connections.")

    http_urls = indicators["http_urls"]
    print(f"\nHTTP/HTTPS URLs ({len(http_urls)}):")
    if http_urls:
        for url in http_urls:
            print(f"  - {url}")
    else:
        print("  None found")

    ip_urls = indicators["ip_urls"]
    print(f"\nIP-Address URLs ({len(ip_urls)}):")
    if ip_urls:
        for url in ip_urls:
            print(f"  - {url}")
    else:
        print("  None found")

    standalone_domains = indicators["standalone_domains"]
    print(f"\nStandalone Domains ({len(standalone_domains)}):")
    if standalone_domains:
        for domain in standalone_domains:
            print(f"  - {domain}")
    else:
        print("  None found")



if __name__ == "__main__":
    target_apk = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_APK_PATH
    inspect_apk(target_apk)