import hashlib
import json
import struct
import sys
import zipfile
import zlib
from pathlib import Path

OUTPUT_C2_APK = Path("samples/apks/test_c2_fixture.apk")


def _uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value != 0:
            byte |= 0x80
        out.append(byte)
        if value == 0:
            break
    return bytes(out)


def _pad4(buf: bytearray | bytes) -> bytes:
    b = bytes(buf)
    rem = len(b) % 4
    return b + (b"\x00" * (4 - rem) if rem else b"")


def _build_string_pool_utf16(strings: list[str]) -> bytes:
    offsets: list[int] = []
    data = bytearray()
    for s in strings:
        offsets.append(len(data))
        encoded = s.encode("utf-16le")
        data += struct.pack("<H", len(s)) + encoded + b"\x00\x00"
    padded_data = _pad4(data)
    header_size = 28
    strings_start = header_size + 4 * len(strings)
    total_size = strings_start + len(padded_data)
    header = struct.pack(
        "<HHIIIIII",
        0x0001,         # RES_STRING_POOL_TYPE
        header_size,
        total_size,
        len(strings),
        0,              # style_count
        0,              # flags (UTF-16LE)
        strings_start,
        0,              # styles_start
    )
    off_table = b"".join(struct.pack("<I", o) for o in offsets)
    return header + off_table + padded_data


def _build_axml_manifest() -> bytes:
    """
    Minimal valid 4-byte-aligned AXML AndroidManifest.xml declaring INTERNET
    permission and one meta-data endpoint URL string for XML provenance tests.
    """
    NO_INDEX = 0xFFFFFFFF
    strings = [
        "name",                                        # 0 -> 0x01010003
        "value",                                       # 1 -> 0x01010024
        "android",                                     # 2
        "http://schemas.android.com/apk/res/android",  # 3
        "manifest",                                    # 4
        "package",                                     # 5
        "com.cargoforensics.c2fixture",                # 6
        "uses-permission",                             # 7
        "android.permission.INTERNET",                 # 8
        "application",                                 # 9
        "meta-data",                                   # 10
        "endpoint_ref",                                # 11
        "https://xml.example.org/manifest-link",       # 12
    ]

    def _attr(ns_idx: int, name_idx: int, val_idx: int) -> bytes:
        return struct.pack(
            "<IIIHBBI",
            ns_idx,
            name_idx,
            val_idx,
            8,      # typed value size
            0,      # res0
            0x03,   # TYPE_STRING
            val_idx,
        )

    def _start_elem(line: int, name_idx: int, attrs: list[bytes]) -> bytes:
        body = struct.pack(
            "<IIHHHHHH",
            NO_INDEX,
            name_idx,
            20,         # attributeStart
            20,         # attributeSize
            len(attrs),
            0, 0, 0,
        ) + b"".join(attrs)
        return struct.pack("<HHIII", 0x0102, 16, 16 + len(body), line, NO_INDEX) + body

    def _end_elem(line: int, name_idx: int) -> bytes:
        return struct.pack("<HHIIIII", 0x0103, 16, 24, line, NO_INDEX, NO_INDEX, name_idx)

    pool = _build_string_pool_utf16(strings)
    res_map = struct.pack("<HHIII", 0x0180, 8, 16, 0x01010003, 0x01010024)
    start_ns = struct.pack("<HHIIIII", 0x0100, 16, 24, 1, NO_INDEX, 2, 3)
    end_ns = struct.pack("<HHIIIII", 0x0101, 16, 24, 10, NO_INDEX, 2, 3)

    chunks = [
        pool,
        res_map,
        start_ns,
        _start_elem(2, 4, [_attr(NO_INDEX, 5, 6)]),
        _start_elem(3, 7, [_attr(3, 0, 8)]),
        _end_elem(3, 7),
        _start_elem(4, 9, []),
        _start_elem(5, 10, [_attr(3, 0, 11), _attr(3, 1, 12)]),
        _end_elem(5, 10),
        _end_elem(6, 9),
        _end_elem(7, 4),
        end_ns,
    ]
    body = b"".join(chunks)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def _build_minimal_resources_arsc() -> bytes:
    """
    Minimal RES_TABLE_TYPE container with a UTF-8 global string pool so
    resource-sourced endpoint extraction can be tested without external tools.
    """
    strings = [
        "CargoForensics C2 Fixture",
        "https://res.example.org/config",
    ]
    offsets: list[int] = []
    data = bytearray()
    for s in strings:
        offsets.append(len(data))
        b = s.encode("utf-8")
        data += bytes([len(s), len(b)]) + b + b"\x00"
    padded_data = _pad4(data)
    header_size = 28
    strings_start = header_size + 4 * len(strings)
    pool_size = strings_start + len(padded_data)
    pool_header = struct.pack(
        "<HHIIIIII",
        0x0001,         # RES_STRING_POOL_TYPE
        header_size,
        pool_size,
        len(strings),
        0,
        0x00000100,     # UTF8_FLAG
        strings_start,
        0,
    )
    pool = pool_header + b"".join(struct.pack("<I", o) for o in offsets) + padded_data
    return struct.pack("<HHII", 0x0002, 12, 12 + len(pool), 0) + pool


def _build_c2_dex_035() -> bytes:
    """
    Builds a spec-compliant DEX 035 binary containing:
    - reportTelemetry()V: public/reserved/private endpoints + URL.<init> + BD-001 indicators
    - colocateOnly()V: standard HTTPS URL + URL.<init> (Tier 2 test)
    - standaloneStrings()V: standalone HTTP/WSS/loopback/link-local/unspecified/domain/shared/negative controls (Tier 1)
    - negativeHelper()V: benign strings only
    """
    CLS_MAIN = "Lcom/cargoforensics/c2fixture/Telemetry;"
    CLS_OBJ = "Ljava/lang/Object;"
    CLS_URL = "Ljava/net/URL;"
    CLS_STR = "Ljava/lang/String;"
    CLS_CR = "Landroid/content/ContentResolver;"
    CLS_SETTINGS = "Landroid/provider/Settings$Secure;"
    CLS_BUILD = "Landroid/os/Build;"
    CLS_VOID = "V"

    # String constants used across methods
    STR_URL_BEACON = "http://203.0.113.10:8080/beacon"
    STR_WS_RESERVED = "ws://198.51.100.20:9001/ws"
    STR_FTP_PRIVATE = "ftp://192.168.10.25:2121/drop"
    STR_TCP_PUBLIC = "tcp://93.184.216.34:4444"
    STR_ANDROID_ID = "android_id"
    STR_COLOC_HTTPS = "https://example.org/api"
    STR_STANDALONE_DOCS = "https://docs.example.net/guide"
    STR_STANDALONE_WSS = "wss://stream.example.org/live"
    STR_LOOPBACK = "http://127.0.0.1:8000/local"
    STR_LINK_LOCAL = "169.254.1.10"
    STR_UNSPECIFIED = "0.0.0.0"
    STR_DOMAIN = "c2-check.example.com"
    STR_SHARED_DUP = "https://shared.example.org/dup"
    STR_NEG_VERSION = "v1.2.3.4"
    STR_NEG_DOTTED = "app.settings.title"
    STR_NEG_BENIGN = "unrelated-local-caption"

    all_strings = sorted(
        {
            CLS_MAIN, CLS_OBJ, CLS_URL, CLS_STR, CLS_CR, CLS_SETTINGS, CLS_BUILD, CLS_VOID,
            "V", "VL", "LLL",
            "<init>", "getString", "SERIAL",
            "reportTelemetry", "colocateOnly", "standaloneStrings", "negativeHelper",
            STR_URL_BEACON, STR_WS_RESERVED, STR_FTP_PRIVATE, STR_TCP_PUBLIC, STR_ANDROID_ID,
            STR_COLOC_HTTPS, STR_STANDALONE_DOCS, STR_STANDALONE_WSS, STR_LOOPBACK,
            STR_LINK_LOCAL, STR_UNSPECIFIED, STR_DOMAIN, STR_SHARED_DUP,
            STR_NEG_VERSION, STR_NEG_DOTTED, STR_NEG_BENIGN,
        }
    )
    s_idx = {s: i for i, s in enumerate(all_strings)}

    all_types = sorted(
        {CLS_MAIN, CLS_OBJ, CLS_URL, CLS_STR, CLS_CR, CLS_SETTINGS, CLS_BUILD, CLS_VOID},
        key=lambda t: s_idx[t],
    )
    t_idx = {t: i for i, t in enumerate(all_types)}

    proto_defs = [
        ("V", CLS_VOID, ()),
        ("VL", CLS_VOID, (CLS_STR,)),
        ("LLL", CLS_STR, (CLS_CR, CLS_STR)),
    ]
    proto_defs.sort(key=lambda p: (t_idx[p[1]], tuple(t_idx[x] for x in p[2])))
    p_idx = {p: i for i, p in enumerate(proto_defs)}

    field_defs = [(CLS_BUILD, CLS_STR, "SERIAL")]
    field_defs.sort(key=lambda f: (t_idx[f[0]], s_idx[f[2]], t_idx[f[1]]))
    f_idx = {f: i for i, f in enumerate(field_defs)}

    method_defs = [
        (CLS_URL, ("VL", CLS_VOID, (CLS_STR,)), "<init>"),
        (CLS_SETTINGS, ("LLL", CLS_STR, (CLS_CR, CLS_STR)), "getString"),
        (CLS_MAIN, ("V", CLS_VOID, ()), "reportTelemetry"),
        (CLS_MAIN, ("V", CLS_VOID, ()), "colocateOnly"),
        (CLS_MAIN, ("V", CLS_VOID, ()), "standaloneStrings"),
        (CLS_MAIN, ("V", CLS_VOID, ()), "negativeHelper"),
    ]
    method_defs.sort(key=lambda m: (t_idx[m[0]], s_idx[m[2]], p_idx[m[1]]))
    m_idx = {m: i for i, m in enumerate(method_defs)}

    def _op_new_instance(reg: int, type_desc: str) -> bytes:
        return struct.pack("<HH", 0x22 | (reg << 8), t_idx[type_desc])

    def _op_const_string(reg: int, text: str) -> bytes:
        return struct.pack("<HH", 0x1A | (reg << 8), s_idx[text])

    def _op_const4_zero(reg: int) -> bytes:
        return struct.pack("<H", 0x12 | (reg << 8))

    def _op_sget_object(reg: int, field_key: tuple) -> bytes:
        return struct.pack("<HH", 0x62 | (reg << 8), f_idx[field_key])

    def _op_invoke_direct_2(reg0: int, reg1: int, meth_key: tuple) -> bytes:
        return struct.pack("<HHH", 0x2070, m_idx[meth_key], reg0 | (reg1 << 4))

    def _op_invoke_static_2(reg0: int, reg1: int, meth_key: tuple) -> bytes:
        return struct.pack("<HHH", 0x2071, m_idx[meth_key], reg0 | (reg1 << 4))

    def _op_return_void() -> bytes:
        return struct.pack("<H", 0x000E)

    url_init_key = (CLS_URL, ("VL", CLS_VOID, (CLS_STR,)), "<init>")
    settings_get_key = (CLS_SETTINGS, ("LLL", CLS_STR, (CLS_CR, CLS_STR)), "getString")
    build_serial_key = (CLS_BUILD, CLS_STR, "SERIAL")

    code_report = (
        _op_new_instance(0, CLS_URL)
        + _op_const_string(1, STR_URL_BEACON)
        + _op_invoke_direct_2(0, 1, url_init_key)
        + _op_const_string(2, STR_WS_RESERVED)
        + _op_const_string(2, STR_FTP_PRIVATE)
        + _op_const_string(2, STR_TCP_PUBLIC)
        + _op_const_string(1, STR_ANDROID_ID)
        + _op_sget_object(2, build_serial_key)
        + _op_const4_zero(0)
        + _op_invoke_static_2(0, 1, settings_get_key)
        + _op_return_void()
    )
    code_coloc = (
        _op_new_instance(0, CLS_URL)
        + _op_const_string(1, STR_COLOC_HTTPS)
        + _op_invoke_direct_2(0, 1, url_init_key)
        + _op_return_void()
    )
    code_standalone = (
        _op_const_string(0, STR_STANDALONE_DOCS)
        + _op_const_string(0, STR_STANDALONE_WSS)
        + _op_const_string(0, STR_LOOPBACK)
        + _op_const_string(0, STR_LINK_LOCAL)
        + _op_const_string(0, STR_UNSPECIFIED)
        + _op_const_string(0, STR_DOMAIN)
        + _op_const_string(0, STR_SHARED_DUP)
        + _op_const_string(0, STR_NEG_VERSION)
        + _op_const_string(0, STR_NEG_DOTTED)
        + _op_return_void()
    )
    code_negative = (
        _op_const_string(0, STR_NEG_BENIGN)
        + _op_return_void()
    )

    def _pack_code_item(regs: int, outs: int, insns: bytes) -> bytes:
        assert len(insns) % 2 == 0
        insns_units = len(insns) // 2
        return _pad4(struct.pack("<HHHHII", regs, 0, outs, 0, 0, insns_units) + insns)

    method_code_blobs = {
        (CLS_MAIN, ("V", CLS_VOID, ()), "reportTelemetry"): _pack_code_item(3, 2, code_report),
        (CLS_MAIN, ("V", CLS_VOID, ()), "colocateOnly"): _pack_code_item(2, 2, code_coloc),
        (CLS_MAIN, ("V", CLS_VOID, ()), "standaloneStrings"): _pack_code_item(1, 0, code_standalone),
        (CLS_MAIN, ("V", CLS_VOID, ()), "negativeHelper"): _pack_code_item(1, 0, code_negative),
    }

    # Layout tables after 112-byte header
    header_size = 0x70
    string_ids_off = header_size
    type_ids_off = string_ids_off + 4 * len(all_strings)
    proto_ids_off = type_ids_off + 4 * len(all_types)
    field_ids_off = proto_ids_off + 12 * len(proto_defs)
    method_ids_off = field_ids_off + 8 * len(field_defs)
    class_defs_off = method_ids_off + 8 * len(method_defs)
    data_off = class_defs_off + 32

    data = bytearray()

    def _cur_off() -> int:
        return data_off + len(data)

    def _align4() -> None:
        rem = _cur_off() % 4
        if rem:
            data.extend(b"\x00" * (4 - rem))

    # Proto parameter type_lists (single loop, no duplicate overwrite)
    proto_param_offs: dict[tuple, int] = {}
    type_list_offsets: list[int] = []
    for p in proto_defs:
        if not p[2]:
            proto_param_offs[p] = 0
        else:
            _align4()
            off = _cur_off()
            proto_param_offs[p] = off
            type_list_offsets.append(off)
            data.extend(struct.pack("<I", len(p[2])))
            for pt in p[2]:
                data.extend(struct.pack("<H", t_idx[pt]))
            _align4()

    # Code items (4-byte aligned)
    code_offs: dict[tuple, int] = {}
    for m_key, blob in method_code_blobs.items():
        _align4()
        code_offs[m_key] = _cur_off()
        data.extend(blob)

    # String data items
    string_data_offs: list[int] = []
    for s in all_strings:
        string_data_offs.append(_cur_off())
        raw_utf8 = s.encode("utf-8")
        data.extend(_uleb128(len(s)) + raw_utf8 + b"\x00")

    # class_data_item (direct_methods sorted by method_idx ascending)
    class_methods = sorted(method_code_blobs.keys(), key=lambda m: m_idx[m])
    class_data_off = _cur_off()
    data.extend(_uleb128(0))  # static_fields
    data.extend(_uleb128(0))  # instance_fields
    data.extend(_uleb128(len(class_methods)))  # direct_methods
    data.extend(_uleb128(0))  # virtual_methods
    prev_m_idx = 0
    for m_key in class_methods:
        idx_val = m_idx[m_key]
        data.extend(_uleb128(idx_val - prev_m_idx))
        prev_m_idx = idx_val
        data.extend(_uleb128(0x0009))  # ACC_PUBLIC | ACC_STATIC
        data.extend(_uleb128(code_offs[m_key]))

    # map_list (4-byte aligned)
    _align4()
    map_off = _cur_off()
    map_items = [
        (0x0000, 1, 0),
        (0x0001, len(all_strings), string_ids_off),
        (0x0002, len(all_types), type_ids_off),
        (0x0003, len(proto_defs), proto_ids_off),
        (0x0004, len(field_defs), field_ids_off),
        (0x0005, len(method_defs), method_ids_off),
        (0x0006, 1, class_defs_off),
    ]
    for tl_off in type_list_offsets:
        map_items.append((0x1001, 1, tl_off))
    map_items.extend([
        (0x2001, len(code_offs), min(code_offs.values())),
        (0x2002, len(string_data_offs), string_data_offs[0]),
        (0x2000, 1, class_data_off),
        (0x1000, 1, map_off),
    ])
    map_items.sort(key=lambda x: x[2])

    data.extend(struct.pack("<I", len(map_items)))
    for m_type, m_size, m_off in map_items:
        data.extend(struct.pack("<HHII", m_type, 0, m_size, m_off))

    file_size = data_off + len(data)

    # Assemble fixed tables
    string_ids_bin = b"".join(struct.pack("<I", o) for o in string_data_offs)
    type_ids_bin = b"".join(struct.pack("<I", s_idx[t]) for t in all_types)
    proto_ids_bin = b"".join(
        struct.pack("<III", s_idx[p[0]], t_idx[p[1]], proto_param_offs[p])
        for p in proto_defs
    )
    field_ids_bin = b"".join(
        struct.pack("<HHI", t_idx[f[0]], t_idx[f[1]], s_idx[f[2]])
        for f in field_defs
    )
    method_ids_bin = b"".join(
        struct.pack("<HHI", t_idx[m[0]], p_idx[m[1]], s_idx[m[2]])
        for m in method_defs
    )
    class_defs_bin = struct.pack(
        "<IIIIIIII",
        t_idx[CLS_MAIN],
        0x0001,         # ACC_PUBLIC
        t_idx[CLS_OBJ],
        0,
        0xFFFFFFFF,
        0,
        class_data_off,
        0,
    )

    header = bytearray(
        struct.pack(
            "<8sI20sIIIIIIIIIIIIIIIIIIII",
            b"dex\n035\x00",
            0,
            b"\x00" * 20,
            file_size,
            header_size,
            0x12345678,
            0, 0,
            map_off,
            len(all_strings), string_ids_off,
            len(all_types), type_ids_off,
            len(proto_defs), proto_ids_off,
            len(field_defs), field_ids_off,
            len(method_defs), method_ids_off,
            1, class_defs_off,
            len(data), data_off,
        )
    )

    dex = bytearray(
        header
        + string_ids_bin
        + type_ids_bin
        + proto_ids_bin
        + field_ids_bin
        + method_ids_bin
        + class_defs_bin
        + data
    )
    sha1 = hashlib.sha1(dex[32:]).digest()
    dex[12:32] = sha1
    adler = zlib.adler32(dex[12:]) & 0xFFFFFFFF
    dex[8:12] = struct.pack("<I", adler)
    return bytes(dex)


def build_c2_fixture() -> Path:
    manifest_bytes = _build_axml_manifest()
    arsc_bytes = _build_minimal_resources_arsc()
    dex_bytes = _build_c2_dex_035()
    res_xml_bytes = (
        b'<?xml version="1.0" encoding="utf-8"?>\n'
        b"<network><endpoint>https://shared.example.org/dup</endpoint></network>\n"
    )
    asset_json_bytes = json.dumps(
        {
            "shared": "https://shared.example.org/dup",
            "ws": "wss://asset.example.org/socket",
        }
    ).encode("utf-8")
    other_props_bytes = b"backup_url=https://other.example.org/fallback\n"

    OUTPUT_C2_APK.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(OUTPUT_C2_APK, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest_bytes)
        zf.writestr("resources.arsc", arsc_bytes)
        zf.writestr("classes.dex", dex_bytes)
        zf.writestr("res/xml/net.xml", res_xml_bytes)
        zf.writestr("assets/config.json", asset_json_bytes)
        zf.writestr("config.properties", other_props_bytes)

    return OUTPUT_C2_APK


if __name__ == "__main__":
    try:
        out_path = build_c2_fixture()
    except Exception as exc:
        print(f"[Error] Failed to build C2 fixture: {exc}", file=sys.stderr)
        sys.exit(1)
    print(f"[OK] Generated controlled C2 infrastructure fixture: {out_path}")