import hashlib
import struct
import sys
import zipfile
import zlib
from pathlib import Path

SOURCE_SAMPLE_APK = Path("samples/apks/HelloWorldSelfAware-1.1.0-android.apk")
OUTPUT_FIXTURE_APK = Path("samples/apks/test_device_id_fixture.apk")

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
TYPE_FIELD_ID_ITEM = 0x0004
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


def build_device_id_dex_035() -> bytes:
    """
    Generates a valid DEX 035 binary containing:
      - Class : com.test.fixture.DeviceIdProbe
      - Method: benignDisplayHelper()V   -> reads Build$VERSION.SDK_INT + "hello-world" (negative control)
      - Method: readDeviceIdentifiers()V -> reads "android_id", Build.SERIAL, Settings$Secure.getString(...)
    """
    raw_strings = [
        "()V",
        "(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;",
        "I",
        "Landroid/content/ContentResolver;",
        "Landroid/os/Build$VERSION;",
        "Landroid/os/Build;",
        "Landroid/provider/Settings$Secure;",
        "Lcom/test/fixture/DeviceIdProbe;",
        "Ljava/lang/Object;",
        "Ljava/lang/String;",
        "LLL",
        "SDK_INT",
        "SERIAL",
        "V",
        "android_id",
        "benignDisplayHelper",
        "getString",
        "hello-world",
        "readDeviceIdentifiers",
    ]
    strings = sorted(set(raw_strings), key=lambda s: s.encode("utf-16-be"))
    str_idx = {s: idx for idx, s in enumerate(strings)}

    type_descriptors = sorted(
        [
            "Landroid/content/ContentResolver;",
            "Landroid/os/Build$VERSION;",
            "Landroid/os/Build;",
            "Landroid/provider/Settings$Secure;",
            "Lcom/test/fixture/DeviceIdProbe;",
            "Ljava/lang/Object;",
            "Ljava/lang/String;",
            "I",
            "V",
        ],
        key=lambda t: str_idx[t],
    )
    type_descriptor_indices = [str_idx[t] for t in type_descriptors]
    type_idx = {t: idx for idx, t in enumerate(type_descriptors)}

    # Proto IDs sorted by (return_type_idx, param_types)
    proto_specs = sorted(
        [
            (str_idx["V"], type_idx["V"], []),
            (
                str_idx["LLL"],
                type_idx["Ljava/lang/String;"],
                [type_idx["Landroid/content/ContentResolver;"], type_idx["Ljava/lang/String;"]],
            ),
        ],
        key=lambda p: (p[1], tuple(p[2])),
    )
    proto_void_idx = next(i for i, p in enumerate(proto_specs) if not p[2])
    proto_get_str_idx = next(i for i, p in enumerate(proto_specs) if len(p[2]) == 2)

    # Field IDs sorted by (class_idx, name_idx, type_idx)
    field_specs = sorted(
        [
            (type_idx["Landroid/os/Build$VERSION;"], type_idx["I"], str_idx["SDK_INT"]),
            (type_idx["Landroid/os/Build;"], type_idx["Ljava/lang/String;"], str_idx["SERIAL"]),
        ],
        key=lambda f: (f[0], f[2], f[1]),
    )
    field_sdk_int_idx = next(
        i for i, f in enumerate(field_specs) if f[2] == str_idx["SDK_INT"]
    )
    field_serial_idx = next(
        i for i, f in enumerate(field_specs) if f[2] == str_idx["SERIAL"]
    )

    # Method IDs sorted by (class_idx, name_idx, proto_idx)
    method_specs = sorted(
        [
            (
                type_idx["Landroid/provider/Settings$Secure;"],
                proto_get_str_idx,
                str_idx["getString"],
            ),
            (
                type_idx["Lcom/test/fixture/DeviceIdProbe;"],
                proto_void_idx,
                str_idx["benignDisplayHelper"],
            ),
            (
                type_idx["Lcom/test/fixture/DeviceIdProbe;"],
                proto_void_idx,
                str_idx["readDeviceIdentifiers"],
            ),
        ],
        key=lambda m: (m[0], m[2], m[1]),
    )
    method_get_string_idx = next(
        i for i, m in enumerate(method_specs) if m[2] == str_idx["getString"]
    )
    method_benign_idx = next(
        i for i, m in enumerate(method_specs) if m[2] == str_idx["benignDisplayHelper"]
    )
    method_read_id_idx = next(
        i for i, m in enumerate(method_specs) if m[2] == str_idx["readDeviceIdentifiers"]
    )

    # Bytecode 1: benignDisplayHelper()V
    #   const-string v0, "hello-world"
    #   sget v1, Landroid/os/Build$VERSION;->SDK_INT:I
    #   return-void
    benign_code = build_code_item(
        registers_size=2,
        ins_size=0,
        outs_size=0,
        insns_units=[
            0x001A,
            str_idx["hello-world"],
            0x0160,
            field_sdk_int_idx,
            0x000E,
        ],
    )

    # Bytecode 2: readDeviceIdentifiers()V
    #   const-string v0, "android_id"
    #   sget-object v1, Landroid/os/Build;->SERIAL:Ljava/lang/String;
    #   const/4 v2, 0
    #   invoke-static {v2, v0}, Landroid/provider/Settings$Secure;->getString(...)Ljava/lang/String;
    #   return-void
    read_id_code = build_code_item(
        registers_size=3,
        ins_size=0,
        outs_size=2,
        insns_units=[
            0x001A,
            str_idx["android_id"],
            0x0162,
            field_serial_idx,
            0x0212,
            0x2071,
            method_get_string_idx,
            0x0002,
            0x000E,
        ],
    )

    string_ids_size = len(strings)
    type_ids_size = len(type_descriptors)
    proto_ids_size = len(proto_specs)
    field_ids_size = len(field_specs)
    method_ids_size = len(method_specs)
    class_defs_size = 1

    string_ids_off = HEADER_SIZE
    type_ids_off = string_ids_off + (string_ids_size * 4)
    proto_ids_off = type_ids_off + (type_ids_size * 4)
    field_ids_off = proto_ids_off + (proto_ids_size * 12)
    method_ids_off = field_ids_off + (field_ids_size * 8)
    class_defs_off = method_ids_off + (method_ids_size * 8)
    data_off = class_defs_off + (class_defs_size * 32)

    data_buf = bytearray()

    # type_list for (Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;
    proto_params_off = data_off + len(data_buf)
    param_types = proto_specs[proto_get_str_idx][2]
    data_buf.extend(struct.pack("<I", len(param_types)))
    for t_i in param_types:
        data_buf.extend(struct.pack("<H", t_i))
    pad_to_4_bytes(data_buf)

    benign_code_off = data_off + len(data_buf)
    data_buf.extend(benign_code)

    read_id_code_off = data_off + len(data_buf)
    data_buf.extend(read_id_code)

    class_data_off = data_off + len(data_buf)
    direct_methods = sorted(
        [
            (method_benign_idx, ACC_PUBLIC | ACC_STATIC, benign_code_off),
            (method_read_id_idx, ACC_PUBLIC | ACC_STATIC, read_id_code_off),
        ],
        key=lambda item: item[0],
    )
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
        (TYPE_FIELD_ID_ITEM, field_ids_size, field_ids_off),
        (TYPE_METHOD_ID_ITEM, method_ids_size, method_ids_off),
        (TYPE_CLASS_DEF_ITEM, class_defs_size, class_defs_off),
        (TYPE_TYPE_LIST, 1, proto_params_off),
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

    string_ids_bytes = b"".join(struct.pack("<I", off) for off in string_data_offsets)
    type_ids_bytes = b"".join(struct.pack("<I", idx) for idx in type_descriptor_indices)
    proto_ids_bytes = b"".join(
        struct.pack("<III", shorty_i, ret_i, proto_params_off if params else 0)
        for shorty_i, ret_i, params in proto_specs
    )
    field_ids_bytes = b"".join(
        struct.pack("<HHI", cls_i, typ_i, name_i)
        for cls_i, typ_i, name_i in field_specs
    )
    method_ids_bytes = b"".join(
        struct.pack("<HHI", cls_i, proto_i, name_i)
        for cls_i, proto_i, name_i in method_specs
    )
    class_defs_bytes = struct.pack(
        "<IIIIIIII",
        type_idx["Lcom/test/fixture/DeviceIdProbe;"],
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
        + field_ids_bytes
        + method_ids_bytes
        + class_defs_bytes
        + data_buf
    )

    sha1_digest = hashlib.sha1(dex_buf[32:]).digest()
    dex_buf[12:32] = sha1_digest

    adler_checksum = zlib.adler32(dex_buf[12:]) & 0xFFFFFFFF
    struct.pack_into("<I", dex_buf, 8, adler_checksum)

    return bytes(dex_buf)


def build_device_id_fixture_apk(
    source_apk: Path = SOURCE_SAMPLE_APK,
    output_apk: Path = OUTPUT_FIXTURE_APK,
) -> None:
    if not source_apk.is_file():
        raise FileNotFoundError(f"Source sample APK not found: {source_apk}")

    with zipfile.ZipFile(source_apk, "r") as zf:
        manifest_bytes = zf.read("AndroidManifest.xml")

    dex_bytes = build_device_id_dex_035()
    output_apk.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output_apk, "w", compression=zipfile.ZIP_DEFLATED) as out_zip:
        out_zip.writestr("AndroidManifest.xml", manifest_bytes)
        out_zip.writestr("classes.dex", dex_bytes)


if __name__ == "__main__":
    try:
        build_device_id_fixture_apk()
    except Exception as exc:
        print(f"[Error] Failed to generate device ID fixture APK: {exc}", file=sys.stderr)
        sys.exit(1)

    print(f"[OK] Generated fixture APK: {OUTPUT_FIXTURE_APK}")
    print(f"     Size (bytes): {OUTPUT_FIXTURE_APK.stat().st_size}")