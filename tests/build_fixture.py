import hashlib
import struct
import sys
import zipfile
import zlib
from pathlib import Path

SOURCE_SAMPLE_APK = Path("samples/apks/HelloWorldSelfAware-1.1.0-android.apk")
OUTPUT_FIXTURE_APK = Path("samples/apks/test_positive_fixture.apk")

DEX_MAGIC = b"dex\n035\x00"
HEADER_SIZE = 0x70  # 112 bytes
ENDIAN_CONSTANT = 0x12345678
NO_INDEX = 0xFFFFFFFF

ACC_PUBLIC = 0x0001
ACC_STATIC = 0x0008

# DEX map_list item type codes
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
    # DEX 035 string_data_item: ULEB128 UTF-16 code unit count + MUTF-8 bytes + null byte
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
        0,  # tries_size
        0,  # debug_info_off
        len(insns_units),  # insns_size in 16-bit code units
    )
    raw = bytearray(header + insns_bytes)
    pad_to_4_bytes(raw)
    return bytes(raw)


def build_minimal_dex_035() -> bytes:
    """
    Constructs a minimal, spec-compliant DEX 035 binary containing:
    - Class : com.test.fixture.NetworkProbe
    - Method: benignHelper()V  -> loads const-string "unrelated-local-string"
    - Method: sendBeacon()V    -> instantiates java.net.URL("https://example.com/test")
    """
    # 1. String pool (MUST be sorted in UTF-16 code point order)
    strings = [
        "()V",                                   # 0
        "(Ljava/lang/String;)V",                 # 1
        "<init>",                                # 2
        "Lcom/test/fixture/NetworkProbe;",       # 3
        "Ljava/lang/Object;",                    # 4
        "Ljava/lang/String;",                    # 5
        "Ljava/net/URL;",                        # 6
        "V",                                     # 7
        "VL",                                    # 8
        "benignHelper",                          # 9
        "https://example.com/test",              # 10
        "sendBeacon",                            # 11
        "unrelated-local-string",                # 12
    ]
    assert strings == sorted(strings, key=lambda s: s.encode("utf-16-be")), (
        "DEX string_ids must be strictly sorted by UTF-16 code units"
    )
    str_idx = {s: idx for idx, s in enumerate(strings)}

    # 2. Type IDs (MUST be sorted by descriptor_idx)
    type_descriptors = [
        "Lcom/test/fixture/NetworkProbe;",       # 0
        "Ljava/lang/Object;",                    # 1
        "Ljava/lang/String;",                    # 2
        "Ljava/net/URL;",                        # 3
        "V",                                     # 4
    ]
    type_descriptor_indices = [str_idx[t] for t in type_descriptors]
    assert type_descriptor_indices == sorted(type_descriptor_indices), (
        "DEX type_ids must be strictly sorted by descriptor_idx"
    )
    type_idx = {t: idx for idx, t in enumerate(type_descriptors)}

    # 3. Prototype IDs (sorted by return_type_idx, then parameter types)
    proto_specs = [
        (str_idx["V"], type_idx["V"], []),
        (str_idx["VL"], type_idx["V"], [type_idx["Ljava/lang/String;"]]),
    ]

    # 4. Method IDs (MUST be sorted by class_idx, then name_idx, then proto_idx)
    method_specs = [
        (type_idx["Lcom/test/fixture/NetworkProbe;"], 0, str_idx["benignHelper"]),
        (type_idx["Lcom/test/fixture/NetworkProbe;"], 0, str_idx["sendBeacon"]),
        (type_idx["Ljava/net/URL;"], 1, str_idx["<init>"]),
    ]
    assert method_specs == sorted(
        method_specs, key=lambda m: (m[0], m[2], m[1])
    ), "DEX method_ids must be sorted by (class_idx, name_idx, proto_idx)"

    # 5. Dalvik bytecode instructions (code_items)
    benign_code = build_code_item(
        registers_size=1,
        ins_size=0,
        outs_size=0,
        insns_units=[
            0x001A,
            str_idx["unrelated-local-string"],
            0x000E,
        ],
    )

    beacon_code = build_code_item(
        registers_size=2,
        ins_size=0,
        outs_size=2,
        insns_units=[
            0x0022,
            type_idx["Ljava/net/URL;"],
            0x011A,
            str_idx["https://example.com/test"],
            0x2070,
            2,       # method_idx for Ljava/net/URL;-><init>(Ljava/lang/String;)V
            0x0010,  # arg count=2; registers v0, v1
            0x000E,
        ],
    )

    # 6. Calculate fixed ID table offsets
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

    # 7. Assemble data section (all multi-byte structures 4-byte aligned)
    data_buf = bytearray()

    # 7a. type_list for proto 1: (Ljava/lang/String;)V
    proto_1_params_off = data_off + len(data_buf)
    data_buf.extend(struct.pack("<IH", 1, type_idx["Ljava/lang/String;"]))
    pad_to_4_bytes(data_buf)

    # 7b. code_items (4-byte aligned)
    benign_code_off = data_off + len(data_buf)
    data_buf.extend(benign_code)

    beacon_code_off = data_off + len(data_buf)
    data_buf.extend(beacon_code)

    # 7c. class_data_item for Lcom/test/fixture/NetworkProbe;
    class_data_off = data_off + len(data_buf)
    class_data_bytes = bytearray()
    class_data_bytes.extend(encode_uleb128(0))  # static_fields_size
    class_data_bytes.extend(encode_uleb128(0))  # instance_fields_size
    class_data_bytes.extend(encode_uleb128(2))  # direct_methods_size
    class_data_bytes.extend(encode_uleb128(0))  # virtual_methods_size

    # direct_methods[0]: benignHelper()V (method_idx = 0)
    class_data_bytes.extend(encode_uleb128(0))  # method_idx_diff = 0
    class_data_bytes.extend(encode_uleb128(ACC_PUBLIC | ACC_STATIC))
    class_data_bytes.extend(encode_uleb128(benign_code_off))

    # direct_methods[1]: sendBeacon()V (method_idx = 1 -> diff = 1)
    class_data_bytes.extend(encode_uleb128(1))  # method_idx_diff = 1
    class_data_bytes.extend(encode_uleb128(ACC_PUBLIC | ACC_STATIC))
    class_data_bytes.extend(encode_uleb128(beacon_code_off))

    data_buf.extend(class_data_bytes)
    pad_to_4_bytes(data_buf)

    # 7d. string_data_items
    string_data_section_off = data_off + len(data_buf)
    string_data_offsets: list[int] = []
    for text in strings:
        string_data_offsets.append(data_off + len(data_buf))
        data_buf.extend(encode_string_data_item(text))
    pad_to_4_bytes(data_buf)

    # 7e. map_list (4-byte aligned)
    map_off = data_off + len(data_buf)
    map_entries = [
        (TYPE_HEADER_ITEM, 1, 0),
        (TYPE_STRING_ID_ITEM, string_ids_size, string_ids_off),
        (TYPE_TYPE_ID_ITEM, type_ids_size, type_ids_off),
        (TYPE_PROTO_ID_ITEM, proto_ids_size, proto_ids_off),
        (TYPE_METHOD_ID_ITEM, method_ids_size, method_ids_off),
        (TYPE_CLASS_DEF_ITEM, class_defs_size, class_defs_off),
        (TYPE_TYPE_LIST, 1, proto_1_params_off),
        (TYPE_CODE_ITEM, 2, benign_code_off),
        (TYPE_CLASS_DATA_ITEM, 1, class_data_off),
        (TYPE_STRING_DATA_ITEM, string_ids_size, string_data_section_off),
        (TYPE_MAP_LIST, 1, map_off),
    ]
    data_buf.extend(struct.pack("<I", len(map_entries)))
    for item_type, item_size, item_offset in map_entries:
        data_buf.extend(struct.pack("<HHII", item_type, 0, item_size, item_offset))

    data_size = len(data_buf)
    file_size = data_off + data_size

    # 8. Assemble ID tables & class_defs
    string_ids_bytes = b"".join(struct.pack("<I", off) for off in string_data_offsets)
    type_ids_bytes = b"".join(struct.pack("<I", idx) for idx in type_descriptor_indices)
    proto_ids_bytes = (
        struct.pack("<III", proto_specs[0][0], proto_specs[0][1], 0)
        + struct.pack("<III", proto_specs[1][0], proto_specs[1][1], proto_1_params_off)
    )
    method_ids_bytes = b"".join(
        struct.pack("<HHI", cls_i, proto_i, name_i)
        for cls_i, proto_i, name_i in method_specs
    )
    class_defs_bytes = struct.pack(
        "<IIIIIIII",
        type_idx["Lcom/test/fixture/NetworkProbe;"],  # class_idx
        ACC_PUBLIC,                                     # access_flags
        type_idx["Ljava/lang/Object;"],                 # superclass_idx
        0,                                              # interfaces_off
        NO_INDEX,                                       # source_file_idx
        0,                                              # annotations_off
        class_data_off,                                 # class_data_off
        0,                                              # static_values_off
    )

    # 9. Assemble DEX header (placeholder checksum & signature first)
    header_bytes = struct.pack(
        "<8sI20sIIIIIIIIIIIIIIIIIIII",
        DEX_MAGIC,
        0,                # checksum placeholder
        b"\x00" * 20,     # signature placeholder
        file_size,
        HEADER_SIZE,
        ENDIAN_CONSTANT,
        0,                # link_size
        0,                # link_off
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
    assert len(header_bytes) == HEADER_SIZE

    dex_buf = bytearray(
        header_bytes
        + string_ids_bytes
        + type_ids_bytes
        + proto_ids_bytes
        + method_ids_bytes
        + class_defs_bytes
        + data_buf
    )
    assert len(dex_buf) == file_size

    # 10. Compute SHA-1 signature (bytes 32..end) and Adler-32 checksum (bytes 12..end)
    sha1_digest = hashlib.sha1(dex_buf[32:]).digest()
    dex_buf[12:32] = sha1_digest

    adler_checksum = zlib.adler32(dex_buf[12:]) & 0xFFFFFFFF
    struct.pack_into("<I", dex_buf, 8, adler_checksum)

    return bytes(dex_buf)


def extract_manifest_from_sample(sample_apk: Path) -> bytes:
    if not sample_apk.is_file():
        raise FileNotFoundError(f"Source sample APK not found: {sample_apk}")

    with zipfile.ZipFile(sample_apk, "r") as zf:
        if "AndroidManifest.xml" not in zf.namelist():
            raise KeyError(f"'AndroidManifest.xml' missing inside {sample_apk}")
        return zf.read("AndroidManifest.xml")


def build_test_fixture_apk(
    source_apk: Path = SOURCE_SAMPLE_APK,
    output_apk: Path = OUTPUT_FIXTURE_APK,
) -> None:
    manifest_bytes = extract_manifest_from_sample(source_apk)
    dex_bytes = build_minimal_dex_035()

    output_apk.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output_apk, "w", compression=zipfile.ZIP_DEFLATED) as out_zip:
        out_zip.writestr("AndroidManifest.xml", manifest_bytes)
        out_zip.writestr("classes.dex", dex_bytes)


if __name__ == "__main__":
    try:
        build_test_fixture_apk()
    except Exception as exc:
        print(f"[Error] Failed to generate test fixture APK: {exc}", file=sys.stderr)
        sys.exit(1)

    print(f"[OK] Generated fixture APK: {OUTPUT_FIXTURE_APK}")
    print(f"     Size (bytes): {OUTPUT_FIXTURE_APK.stat().st_size}")