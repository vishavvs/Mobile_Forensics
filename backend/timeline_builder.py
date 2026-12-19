import csv
import io
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEMO_DATASET_PATH = PROJECT_ROOT / "samples" / "timeline" / "synthetic_demo_events.json"

SYNTHETIC_LABEL = "SYNTHETIC / DEMONSTRATION DATA"
REQUIRED_FIELDS = ("event_type", "description", "source_artifact")

_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_OFFSET_RE = re.compile(r"^([+-])(\d{2}):?(\d{2})$")
_ENDS_WITH_Z_RE = re.compile(r"[zZ]$")
_MULTI_WS_RE = re.compile(r"\s+")

DUPLICATE_CRITERION_TEXT = (
    "Exact match on normalized UTC timestamp (or status + raw timestamp for undated records), "
    "event_type, whitespace-collapsed description, and source_artifact (case-insensitive). "
    "Similar descriptions or differing timestamps are NOT merged, and duplicate records are "
    "flagged rather than deleted so original evidence references remain intact."
)


def _collapse_ws(value: str) -> str:
    return _MULTI_WS_RE.sub(" ", value).strip()


def _parse_tz_offset(raw_tz: str) -> tuple[timezone | None, str | None]:
    tz_text = raw_tz.strip()
    if tz_text.upper() in {"Z", "UTC"}:
        return timezone.utc, ("Z" if tz_text.upper() == "Z" else "UTC")

    match = _OFFSET_RE.match(tz_text)
    if not match:
        return None, None

    sign_char, hh_str, mm_str = match.groups()
    hours = int(hh_str)
    minutes = int(mm_str)
    if hours > 23 or minutes > 59:
        return None, None

    delta = timedelta(hours=hours, minutes=minutes)
    if sign_char == "-":
        delta = -delta
    return timezone(delta), f"{sign_char}{hours:02d}:{minutes:02d}"


def _format_tz_offset(tzinfo) -> str:
    offset = tzinfo.utcoffset(None)
    if offset is None:
        return "unknown"
    total_seconds = int(offset.total_seconds())
    sign_char = "+" if total_seconds >= 0 else "-"
    abs_sec = abs(total_seconds)
    hours, rem = divmod(abs_sec, 3600)
    minutes = rem // 60
    return f"{sign_char}{hours:02d}:{minutes:02d}"


def _parse_timestamp_field(
    raw_timestamp, raw_timezone
) -> tuple[datetime | None, str | None, str | None, str, str | None]:
    tz_input = (
        str(raw_timezone).strip()
        if raw_timezone is not None and str(raw_timezone).strip()
        else None
    )

    if raw_timestamp is None or str(raw_timestamp).strip() == "":
        return (
            None,
            None,
            tz_input,
            "missing",
            "Timestamp missing in source record; kept separate without inventing a value.",
        )

    ts_text = str(raw_timestamp).strip()

    if _DATE_ONLY_RE.match(ts_text):
        try:
            datetime.strptime(ts_text, "%Y-%m-%d")
        except ValueError:
            return (
                None,
                None,
                tz_input,
                "invalid",
                f"Invalid calendar date '{ts_text}'.",
            )
        return (
            None,
            None,
            tz_input,
            "invalid",
            "Date-only value lacks time and timezone; kept separate without inventing 00:00:00Z.",
        )

    try:
        parsed = datetime.fromisoformat(ts_text)
    except ValueError:
        return (
            None,
            None,
            tz_input,
            "invalid",
            f"Unparseable timestamp format '{ts_text}'.",
        )

    if parsed.tzinfo is not None:
        inline_label = (
            "Z" if _ENDS_WITH_Z_RE.search(ts_text) else _format_tz_offset(parsed.tzinfo)
        )
        note = None
        if tz_input:
            extra_tz, extra_label = _parse_tz_offset(tz_input)
            if extra_tz is not None and extra_tz.utcoffset(None) != parsed.utcoffset():
                note = (
                    f"Inline offset ({inline_label}) used; differs from separate "
                    f"timezone field ({extra_label})."
                )
        utc_dt = parsed.astimezone(timezone.utc)
        return utc_dt, utc_dt.isoformat(), inline_label, "normalized_utc", note

    # Naive datetime (no inline timezone offset)
    if tz_input:
        tz_obj, tz_label = _parse_tz_offset(tz_input)
        if tz_obj is not None:
            utc_dt = parsed.replace(tzinfo=tz_obj).astimezone(timezone.utc)
            return (
                utc_dt,
                utc_dt.isoformat(),
                tz_label,
                "normalized_utc",
                f"Normalized to UTC using explicit timezone field ({tz_label}).",
            )
        return (
            None,
            None,
            tz_input,
            "invalid",
            f"Unsupported timezone value '{tz_input}'; expected Z, UTC, or ±HH:MM.",
        )

    return (
        None,
        None,
        None,
        "invalid",
        "Timestamp lacks timezone offset; not assumed as UTC or local time.",
    )


def _clean_required_str(record: dict, key: str, record_ref: str) -> str:
    raw_val = record.get(key)
    if raw_val is None or str(raw_val).strip() == "":
        raise ValueError(f"Record '{record_ref}' is missing required field '{key}'.")
    return _collapse_ws(str(raw_val))


def _parse_json_records(text: str) -> list[tuple[str, dict]]:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed JSON file: {exc.msg} (line {exc.lineno}).") from exc

    if isinstance(payload, list):
        raw_list = payload
    elif isinstance(payload, dict) and isinstance(payload.get("events"), list):
        raw_list = payload["events"]
    else:
        raise ValueError(
            "Invalid JSON structure: expected a JSON array of event objects "
            "or an object containing an 'events' array."
        )

    records: list[tuple[str, dict]] = []
    for idx, item in enumerate(raw_list):
        if not isinstance(item, dict):
            raise ValueError(
                f"Invalid JSON record at index {idx}: expected an object, got {type(item).__name__}."
            )
        records.append((f"json_index:{idx}", item))
    return records


def _parse_csv_records(text: str) -> list[tuple[str, dict]]:
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError("Invalid CSV file: missing header row.")

    cleaned_headers = [h.strip() if isinstance(h, str) else "" for h in reader.fieldnames]
    missing_cols = [col for col in REQUIRED_FIELDS if col not in cleaned_headers]
    if missing_cols:
        raise ValueError(
            f"Invalid CSV file: missing required column(s): {', '.join(missing_cols)}."
        )

    reader.fieldnames = cleaned_headers
    records: list[tuple[str, dict]] = []
    for row_num, row in enumerate(reader, start=2):
        if None in row:
            raise ValueError(
                f"Malformed CSV row {row_num}: contains more values than header columns."
            )
        # Skip completely blank trailing lines
        if all(val is None or str(val).strip() == "" for val in row.values()):
            continue
        records.append((f"csv_row:{row_num}", row))
    return records


def _duplicate_key(event: dict) -> tuple:
    if event["timestamp_status"] == "normalized_utc":
        return (
            "normalized_utc",
            event["timestamp"],
            event["event_type"].casefold(),
            _collapse_ws(event["description"]).casefold(),
            event["source_artifact"].casefold(),
        )
    raw_norm = (event["original_timestamp"] or "").strip()
    return (
        event["timestamp_status"],
        raw_norm,
        event["event_type"].casefold(),
        _collapse_ws(event["description"]).casefold(),
        event["source_artifact"].casefold(),
    )


def build_timeline_from_bytes(
    raw_bytes: bytes,
    file_name: str,
    *,
    data_origin: str = "uploaded_dataset",
) -> dict:
    if not raw_bytes:
        raise ValueError("Uploaded evidence file is empty (0 bytes).")

    ext = Path(file_name).suffix.lower()
    if ext not in {".json", ".csv"}:
        raise ValueError("Invalid file format. Only .json and .csv files are accepted.")

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("Invalid file encoding: expected UTF-8 JSON or CSV text.") from exc

    if ext == ".json":
        parsed_records = _parse_json_records(text)
        source_format = "json"
    else:
        parsed_records = _parse_csv_records(text)
        source_format = "csv"

    dated_items: list[tuple[datetime, int, dict]] = []
    undated_events: list[dict] = []

    missing_count = 0
    invalid_count = 0

    for seq_idx, (record_ref, raw_record) in enumerate(parsed_records, start=1):
        event_type = _clean_required_str(raw_record, "event_type", record_ref)
        description = _clean_required_str(raw_record, "description", record_ref)
        source_artifact = _clean_required_str(raw_record, "source_artifact", record_ref)

        raw_ts = raw_record.get("timestamp")
        raw_tz = raw_record.get("timezone")
        original_ts = None if raw_ts is None else str(raw_ts)

        utc_dt, normalized_ts, tz_label, ts_status, ts_note = _parse_timestamp_field(
            raw_ts, raw_tz
        )

        event_obj = {
            "event_id": f"TL-{seq_idx:03d}",
            "timestamp": normalized_ts,
            "event_type": event_type,
            "description": description,
            "source_artifact": source_artifact,
            "original_timestamp": original_ts,
            "timezone": tz_label,
            "timestamp_status": ts_status,
            "timestamp_note": ts_note,
            "record_ref": record_ref,
            "is_duplicate": False,
            "duplicate_group_id": None,
            "duplicate_of": None,
        }

        if ts_status == "normalized_utc" and utc_dt is not None:
            dated_items.append((utc_dt, seq_idx, event_obj))
        else:
            if ts_status == "missing":
                missing_count += 1
            else:
                invalid_count += 1
            undated_events.append(event_obj)

    # Sort chronologically by normalized UTC datetime (stable tie-breaker on input order)
    dated_items.sort(key=lambda item: (item[0], item[1]))
    chronological_events = [item[2] for item in dated_items]

    # Non-destructive duplicate detection across chronological + undated events
    seen_primary: dict[tuple, dict] = {}
    groups_by_key: dict[tuple, list[dict]] = {}

    for event in (*chronological_events, *undated_events):
        dup_key = _duplicate_key(event)
        if dup_key not in seen_primary:
            seen_primary[dup_key] = event
            groups_by_key[dup_key] = [event]
        else:
            groups_by_key[dup_key].append(event)

    duplicate_groups: list[dict] = []
    duplicate_records_flagged = 0
    group_counter = 1

    for members in groups_by_key.values():
        if len(members) < 2:
            continue
        group_id = f"DUP-{group_counter:03d}"
        group_counter += 1
        primary_id = members[0]["event_id"]

        for idx, member in enumerate(members):
            member["duplicate_group_id"] = group_id
            if idx > 0:
                member["is_duplicate"] = True
                member["duplicate_of"] = primary_id
                duplicate_records_flagged += 1

        duplicate_groups.append(
            {
                "duplicate_group_id": group_id,
                "primary_event_id": primary_id,
                "record_count": len(members),
                "event_ids": [m["event_id"] for m in members],
                "record_refs": [m["record_ref"] for m in members],
                "timestamp": members[0]["timestamp"],
                "original_timestamps": [m["original_timestamp"] for m in members],
                "event_type": members[0]["event_type"],
                "source_artifact": members[0]["source_artifact"],
            }
        )

    disclaimer = (
        "All records in this built-in demonstration dataset are fictional and were NOT "
        "extracted from a real mobile device."
        if data_origin == "synthetic_demo"
        else "Uploaded records are displayed as SYNTHETIC / DEMONSTRATION DATA for workflow "
        "testing; this module does not certify real-device forensic extraction."
    )

    return {
        "data_classification": SYNTHETIC_LABEL,
        "data_origin": data_origin,
        "source_file": Path(file_name).name,
        "source_format": source_format,
        "disclaimer": disclaimer,
        "duplicate_criterion": DUPLICATE_CRITERION_TEXT,
        "summary": {
            "total_records": len(parsed_records),
            "chronological_count": len(chronological_events),
            "undated_count": len(undated_events),
            "missing_timestamp_count": missing_count,
            "invalid_timestamp_count": invalid_count,
            "duplicate_group_count": len(duplicate_groups),
            "duplicate_records_flagged": duplicate_records_flagged,
        },
        "chronological_events": chronological_events,
        "undated_events": undated_events,
        "duplicate_groups": duplicate_groups,
        "empty_dataset_note": (
            "Dataset is valid but contains zero evidence records."
            if len(parsed_records) == 0
            else None
        ),
    }


def load_demo_timeline() -> dict:
    if not DEMO_DATASET_PATH.is_file():
        raise FileNotFoundError(
            f"Synthetic demonstration dataset not found: {DEMO_DATASET_PATH}"
        )
    raw_bytes = DEMO_DATASET_PATH.read_bytes()
    return build_timeline_from_bytes(
        raw_bytes,
        DEMO_DATASET_PATH.name,
        data_origin="synthetic_demo",
    )