import hashlib
import struct
import sys
import zipfile
import zlib
from pathlib import Path

SOURCE_SAMPLE_APK = Path("samples/apks/HelloWorldSelfAware-1.1.0-android.apk")
OUTPUT_API_ONLY_APK = Path("samples/apks/test_location_api_only_fixture.apk")
OUTPUT_PERM_ONLY_APK = Path("samples/apks/test_location_permission_only_fixture.apk")
OUTPUT_FULL_APK = Path("samples/apks/test_location_full_fixture.apk")

DEX_MAGIC = b"dex\n035\x00"
HEADER_SIZE = 0x70
ENDIAN_CONSTANT = 0x12345678
NO_INDEX = 0xFFFFFFFF

ACC_PUBLIC = 0x0001
ACC_STATIC = 0x0008

TYPE_HEADER_ITEM = 0x0000
TYPE_STRING_ID_ITEM = 0x0001
TYPE_TYPE_ID_ITEM = 0x0002
TYPE_PROTO_ID_ITEM = 0x0003
TYPE_METHOD_ID_ITEM = 0x0005
TYPE_CLASS_DEF_ITEM = 0x0006
TYPE_MAP_LIST = 0x1000
TYPE_TYPE_LIST = 0x1001
TYPE_CLASS_DATA_ITEM = 0x2000
TYPE_CODE_ITEM = 0x2001
TYPE_STRING_DATA_ITEM = 0x2002


def encode_uleb128(value: int) -> bytes:
    if value < 0:
        raise ValueError(f"ULEB128 cannot encode negative integer: {value}")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value != 0:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def pad_to_4_bytes(buf: bytearray) -> None:
    remainder = len(buf) % 4
    if remainder:
        buf.extend(b"\x00" * (4 - remainder))


def encode_string_data_item(text: str) -> bytes:
    utf16_len = len(text.encode("utf-16-le")) // 2
    return encode_uleb128(utf16_len) + text.encode("utf-8") + b"\x00"


def build_code_item(
    registers_size: int,
    ins_size: int,
    outs_size: int,
    insns_units: list[int],
) -> bytes:
    insns_bytes = b"".join(struct.pack("<H", unit) for unit in insns_units)
    header = struct.pack(
        "<HHHHII",
        registers_size,
        ins_size,
        outs_size,
        0,
        0,
        len(insns_units),
    )
    raw = bytearray(header + insns_bytes)
    pad_to_4_bytes(raw)
    return bytes(raw)


def build_binary_manifest_with_permission(
    package_name: str = "com.test.fixture.location",
    permission_name: str = "android.permission.ACCESS_FINE_LOCATION",
) -> bytes:
    """
    Constructs a minimal, valid Android Binary XML (AXML) AndroidManifest.xml
    declaring a single <uses-permission android:name="..."/> element.
    """
    # String index 0 ("name") is mapped to android.R.attr.name (0x01010003) via resource map.
    strings = [
        "name",
        "android",
        "http://schemas.android.com/apk/res/android",
        "manifest",
        "package",
        package_name,
        "uses-permission",
        permission_name,
        "application",
    ]
    s_idx = {s: i for i, s in enumerate(strings)}

    # 1. String Pool Chunk (RES_STRING_POOL_TYPE = 0x0001, UTF-8)
    encoded_strings = bytearray()
    string_offsets: list[int] = []
    for s in strings:
        string_offsets.append(len(encoded_strings))
        raw_utf8 = s.encode("utf-8")
        utf16_len = len(s.encode("utf-16-le")) // 2
        encoded_strings.append(utf16_len & 0x7F)
        encoded_strings.append(len(raw_utf8) & 0x7F)
        encoded_strings.extend(raw_utf8)
        encoded_strings.append(0x00)
    pad_to_4_bytes(encoded_strings)

    sp_header_size = 0x1C
    offsets_bytes = b"".join(struct.pack("<I", off) for off in string_offsets)
    strings_start = sp_header_size + len(offsets_bytes)
    sp_chunk_size = strings_start + len(encoded_strings)

    string_pool_chunk = (
        struct.pack(
            "<HHIIIII",
            0x0001,          # RES_STRING_POOL_TYPE
            sp_header_size,
            sp_chunk_size,
            len(strings),
            0,               # styleCount
            0x00000100,      # UTF8_FLAG
            strings_start,
        )
        + struct.pack("<I", 0)  # stylesStart
        + offsets_bytes
        + bytes(encoded_strings)
    )

    # 2. Resource Map Chunk (RES_XML_RESOURCE_MAP_TYPE = 0x0180)
    # Maps string index 0 ("name") -> 0x01010003 (android:name)
    res_map_chunk = struct.pack("<HHII", 0x0180, 0x0008, 0x000C, 0x01010003)

    def _start_ns(prefix_i: int, uri_i: int) -> bytes:
        return struct.pack(
            "<HHIIII",
            0x0100,  # RES_XML_START_NAMESPACE_TYPE
            0x0010,
            0x0018,
            1,
            NO_INDEX,
            prefix_i,
        ) + struct.pack("<I", uri_i)

    def _end_ns(prefix_i: int, uri_i: int) -> bytes:
        return struct.pack(
            "<HHIIII",
            0x0101,  # RES_XML_END_NAMESPACE_TYPE
            0x0010,
            0x0018,
            1,
            NO_INDEX,
            prefix_i,
        ) + struct.pack("<I", uri_i)

    def _start_elem(name_i: int, attrs: list[tuple[int, int, int]]) -> bytes:
        attr_bytes = bytearray()
        for attr_ns, attr_name, val_str_i in attrs:
            attr_bytes.extend(
                struct.pack(
                    "<IIIHBBI",
                    attr_ns,
                    attr_name,
                    val_str_i,  # rawValue
                    0x0008,     # typedValue size
                    0,          # res0
                    0x03,       # TYPE_STRING
                    val_str_i,  # data
                )
            )
        chunk_size = 0x24 + len(attr_bytes)
        header = struct.pack(
            "<HHIIIIIHHHHHH",
            0x0102,  # RES_XML_START_ELEMENT_TYPE
            0x0010,
            chunk_size,
            1,
            NO_INDEX,
            NO_INDEX,
            name_i,
            0x0014,  # attributeStart
            0x0014,  # attributeSize
            len(attrs),
            0,
            0,
            0,
        )    
        return header + bytes(attr_bytes)

    def _end_elem(name_i: int) -> bytes:
        return struct.pack(
            "<HHIIII",
            0x0103,  # RES_XML_END_ELEMENT_TYPE
            0x0010,
            0x0018,
            1,
            NO_INDEX,
            NO_INDEX,
        ) + struct.pack("<I", name_i)

    ns_uri_idx = s_idx["http://schemas.android.com/apk/res/android"]
    body = (
        _start_ns(s_idx["android"], ns_uri_idx)
        + _start_elem(
            s_idx["manifest"],
            [(NO_INDEX, s_idx["package"], s_idx[package_name])],
        )
        + _start_elem(
            s_idx["uses-permission"],
            [(ns_uri_idx, s_idx["name"], s_idx[permission_name])],
        )
        + _end_elem(s_idx["uses-permission"])
        + _start_elem(s_idx["application"], [])
        + _end_elem(s_idx["application"])
        + _end_elem(s_idx["manifest"])
        + _end_ns(s_idx["android"], ns_uri_idx)
    )

    total_size = 8 + len(string_pool_chunk) + len(res_map_chunk) + len(body)
    xml_header = struct.pack("<HHI", 0x0003, 0x0008, total_size)
    return xml_header + string_pool_chunk + res_map_chunk + body


def build_location_dex_035(include_location_api: bool = True) -> bytes:
    """
    Constructs a valid DEX 035 binary containing:
      - Class : com.test.fixture.LocationProbe
      - Negative-control method: benignStatusHelper()V -> loads "location-ui-label"
      - Positive method (when include_location_api=True): fetchDeviceLocation()V
          -> invokes android.location.LocationManager.getLastKnownLocation(String)
    """
    raw_strings = [
        "()V",
        "(Ljava/lang/String;)Landroid/location/Location;",
        "Landroid/location/Location;",
        "Landroid/location/LocationManager;",
        "Lcom/test/fixture/LocationProbe;",
        "Ljava/lang/Object;",
        "Ljava/lang/String;",
        "LL",
        "V",
        "benignStatusHelper",
        "fetchDeviceLocation",
        "getLastKnownLocation",
        "gps",
        "location-ui-label",
    ]
    strings = sorted(set(raw_strings), key=lambda s: s.encode("utf-16-be"))
    str_idx = {s: idx for idx, s in enumerate(strings)}

    type_descriptors = sorted(
        [
            "Landroid/location/Location;",
            "Landroid/location/LocationManager;",
            "Lcom/test/fixture/LocationProbe;",
            "Ljava/lang/Object;",
            "Ljava/lang/String;",
            "V",
        ],
        key=lambda t: str_idx[t],
    )
    type_descriptor_indices = [str_idx[t] for t in type_descriptors]
    type_idx = {t: idx for idx, t in enumerate(type_descriptors)}

    proto_specs = sorted(
        [
            (str_idx["V"], type_idx["V"], []),
            (
                str_idx["LL"],
                type_idx["Landroid/location/Location;"],
                [type_idx["Ljava/lang/String;"]],
            ),
        ],
        key=lambda p: (p[1], tuple(p[2])),
    )
    proto_void_idx = next(i for i, p in enumerate(proto_specs) if not p[2])
    proto_get_loc_idx = next(i for i, p in enumerate(proto_specs) if len(p[2]) == 1)

    raw_methods = [
        (
            type_idx["Lcom/test/fixture/LocationProbe;"],
            proto_void_idx,
            str_idx["benignStatusHelper"],
        ),
    ]
    if include_location_api:
        raw_methods.extend([
            (
                type_idx["Landroid/location/LocationManager;"],
                proto_get_loc_idx,
                str_idx["getLastKnownLocation"],
            ),
            (
                type_idx["Lcom/test/fixture/LocationProbe;"],
                proto_void_idx,
                str_idx["fetchDeviceLocation"],
            ),
        ])

    method_specs = sorted(raw_methods, key=lambda m: (m[0], m[2], m[1]))
    method_benign_idx = next(
        i for i, m in enumerate(method_specs) if m[2] == str_idx["benignStatusHelper"]
    )

    benign_code = build_code_item(
        registers_size=1,
        ins_size=0,
        outs_size=0,
        insns_units=[
            0x001A,
            str_idx["location-ui-label"],
            0x000E,
        ],
    )

    fetch_code = None
    method_fetch_idx = None
    if include_location_api:
        method_get_loc_idx = next(
            i for i, m in enumerate(method_specs) if m[2] == str_idx["getLastKnownLocation"]
        )
        method_fetch_idx = next(
            i for i, m in enumerate(method_specs) if m[2] == str_idx["fetchDeviceLocation"]
        )
        # const/4 v0, 0
        # const-string v1, "gps"
        # invoke-virtual {v0, v1}, Landroid/location/LocationManager;->getLastKnownLocation(Ljava/lang/String;)Landroid/location/Location;
        # return-void
        fetch_code = build_code_item(
            registers_size=2,
            ins_size=0,
            outs_size=2,
            insns_units=[
                0x0012,
                0x011A,
                str_idx["gps"],
                0x206E,
                method_get_loc_idx,
                0x0010,
                0x000E,
            ],
        )

    string_ids_size = len(strings)
    type_ids_size = len(type_descriptors)
    proto_ids_size = len(proto_specs)
    field_ids_size = 0
    method_ids_size = len(method_specs)
    class_defs_size = 1

    string_ids_off = HEADER_SIZE
    type_ids_off = string_ids_off + (string_ids_size * 4)
    proto_ids_off = type_ids_off + (type_ids_size * 4)
    field_ids_off = 0
    method_ids_off = proto_ids_off + (proto_ids_size * 12)
    class_defs_off = method_ids_off + (method_ids_size * 8)
    data_off = class_defs_off + (class_defs_size * 32)

    data_buf = bytearray()

    proto_params_off = data_off + len(data_buf)
    param_types = proto_specs[proto_get_loc_idx][2]
    data_buf.extend(struct.pack("<I", len(param_types)))
    for t_i in param_types:
        data_buf.extend(struct.pack("<H", t_i))
    pad_to_4_bytes(data_buf)

    benign_code_off = data_off + len(data_buf)
    data_buf.extend(benign_code)

    direct_methods_list = [
        (method_benign_idx, ACC_PUBLIC | ACC_STATIC, benign_code_off),
    ]
    code_items_count = 1
    if include_location_api and fetch_code is not None and method_fetch_idx is not None:
        fetch_code_off = data_off + len(data_buf)
        data_buf.extend(fetch_code)
        direct_methods_list.append(
            (method_fetch_idx, ACC_PUBLIC | ACC_STATIC, fetch_code_off)
        )
        code_items_count = 2

    class_data_off = data_off + len(data_buf)
    direct_methods = sorted(direct_methods_list, key=lambda item: item[0])
    class_data_bytes = bytearray()
    class_data_bytes.extend(encode_uleb128(0))
    class_data_bytes.extend(encode_uleb128(0))
    class_data_bytes.extend(encode_uleb128(len(direct_methods)))
    class_data_bytes.extend(encode_uleb128(0))

    prev_m_idx = 0
    for m_idx, flags, c_off in direct_methods:
        class_data_bytes.extend(encode_uleb128(m_idx - prev_m_idx))
        class_data_bytes.extend(encode_uleb128(flags))
        class_data_bytes.extend(encode_uleb128(c_off))
        prev_m_idx = m_idx

    data_buf.extend(class_data_bytes)
    pad_to_4_bytes(data_buf)

    string_data_section_off = data_off + len(data_buf)
    string_data_offsets: list[int] = []
    for text in strings:
        string_data_offsets.append(data_off + len(data_buf))
        data_buf.extend(encode_string_data_item(text))
    pad_to_4_bytes(data_buf)

    map_off = data_off + len(data_buf)
    map_entries = [
        (TYPE_HEADER_ITEM, 1, 0),
        (TYPE_STRING_ID_ITEM, string_ids_size, string_ids_off),
        (TYPE_TYPE_ID_ITEM, type_ids_size, type_ids_off),
        (TYPE_PROTO_ID_ITEM, proto_ids_size, proto_ids_off),
        (TYPE_METHOD_ID_ITEM, method_ids_size, method_ids_off),
        (TYPE_CLASS_DEF_ITEM, class_defs_size, class_defs_off),
        (TYPE_TYPE_LIST, 1, proto_params_off),
        (TYPE_CODE_ITEM, code_items_count, benign_code_off),
        (TYPE_CLASS_DATA_ITEM, 1, class_data_off),
        (TYPE_STRING_DATA_ITEM, string_ids_size, string_data_section_off),
        (TYPE_MAP_LIST, 1, map_off),
    ]
    data_buf.extend(struct.pack("<I", len(map_entries)))
    for item_type, item_size, item_offset in map_entries:
        data_buf.extend(struct.pack("<HHII", item_type, 0, item_size, item_offset))

    data_size = len(data_buf)
    file_size = data_off + data_size

    string_ids_bytes = b"".join(struct.pack("<I", off) for off in string_data_offsets)
    type_ids_bytes = b"".join(struct.pack("<I", idx) for idx in type_descriptor_indices)
    proto_ids_bytes = b"".join(
        struct.pack("<III", shorty_i, ret_i, proto_params_off if params else 0)
        for shorty_i, ret_i, params in proto_specs
    )
    method_ids_bytes = b"".join(
        struct.pack("<HHI", cls_i, proto_i, name_i)
        for cls_i, proto_i, name_i in method_specs
    )
    class_defs_bytes = struct.pack(
        "<IIIIIIII",
        type_idx["Lcom/test/fixture/LocationProbe;"],
        ACC_PUBLIC,
        type_idx["Ljava/lang/Object;"],
        0,
        NO_INDEX,
        0,
        class_data_off,
        0,
    )

    header_bytes = struct.pack(
        "<8sI20sIIIIIIIIIIIIIIIIIIII",
        DEX_MAGIC,
        0,
        b"\x00" * 20,
        file_size,
        HEADER_SIZE,
        ENDIAN_CONSTANT,
        0,
        0,
        map_off,
        string_ids_size,
        string_ids_off,
        type_ids_size,
        type_ids_off,
        proto_ids_size,
        proto_ids_off,
        field_ids_size,
        field_ids_off,
        method_ids_size,
        method_ids_off,
        class_defs_size,
        class_defs_off,
        data_size,
        data_off,
    )

    dex_buf = bytearray(
        header_bytes
        + string_ids_bytes
        + type_ids_bytes
        + proto_ids_bytes
        + method_ids_bytes
        + class_defs_bytes
        + data_buf
    )

    sha1_digest = hashlib.sha1(dex_buf[32:]).digest()
    dex_buf[12:32] = sha1_digest

    adler_checksum = zlib.adler32(dex_buf[12:]) & 0xFFFFFFFF
    struct.pack_into("<I", dex_buf, 8, adler_checksum)

    return bytes(dex_buf)


def _write_apk(output_apk: Path, manifest_bytes: bytes, dex_bytes: bytes) -> None:
    output_apk.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output_apk, "w", compression=zipfile.ZIP_DEFLATED) as out_zip:
        out_zip.writestr("AndroidManifest.xml", manifest_bytes)
        out_zip.writestr("classes.dex", dex_bytes)


def build_all_location_fixtures() -> None:
    if not SOURCE_SAMPLE_APK.is_file():
        raise FileNotFoundError(f"Source sample APK not found: {SOURCE_SAMPLE_APK}")

    with zipfile.ZipFile(SOURCE_SAMPLE_APK, "r") as zf:
        manifest_no_perm = zf.read("AndroidManifest.xml")

    manifest_with_perm = build_binary_manifest_with_permission(
        package_name="com.test.fixture.location",
        permission_name="android.permission.ACCESS_FINE_LOCATION",
    )

    dex_with_api = build_location_dex_035(include_location_api=True)
    dex_without_api = build_location_dex_035(include_location_api=False)

    # 1. API reference only (+ negative control benignStatusHelper)
    _write_apk(OUTPUT_API_ONLY_APK, manifest_no_perm, dex_with_api)

    # 2. Permission only (Manifest declares ACCESS_FINE_LOCATION, no location API in DEX)
    _write_apk(OUTPUT_PERM_ONLY_APK, manifest_with_perm, dex_without_api)

    # 3. Permission + API reference (+ negative control benignStatusHelper)
    _write_apk(OUTPUT_FULL_APK, manifest_with_perm, dex_with_api)


if __name__ == "__main__":
    try:
        build_all_location_fixtures()
    except Exception as exc:
        print(f"[Error] Failed to generate location fixture APKs: {exc}", file=sys.stderr)
        sys.exit(1)

    for apk_file in (OUTPUT_API_ONLY_APK, OUTPUT_PERM_ONLY_APK, OUTPUT_FULL_APK):
        print(f"[OK] Generated: {apk_file} ({apk_file.stat().st_size} bytes)")