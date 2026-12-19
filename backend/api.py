import gc
import os
import sys
import tempfile
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware

# Ensure project root is importable regardless of current working directory
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from apk_inspector import analyze_apk  # noqa: E402
from backend.timeline_builder import build_timeline_from_bytes, load_demo_timeline  # noqa: E402

MAX_UPLOAD_SIZE_BYTES = 50 * 1024 * 1024  # 50 MB
UPLOAD_CHUNK_SIZE = 65536
ZIP_MAGIC_HEADER = b"PK\x03\x04"
TEMP_FILE_PREFIX = "cargoforensics_upload_"
MAX_TIMELINE_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB

app = FastAPI(
    title="CargoForensics API",
    version="0.1.0",
    description="Static Android APK forensic analysis API wrapping apk_inspector.py",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


def _cleanup_temp_file(temp_path: Path | None) -> None:
    if temp_path is None:
        return
    gc.collect()
    try:
        if temp_path.exists():
            os.unlink(temp_path)
    except OSError:
        pass


@app.get("/api/health")
def health_check() -> dict:
    return {
        "status": "ok",
        "service": "CargoForensics API",
        "version": "0.1.0",
    }


@app.post("/api/analyze")
async def analyze_uploaded_apk(file: UploadFile = File(...)) -> dict:
    if not file or not file.filename:
        raise HTTPException(status_code=400, detail="No APK file provided.")

    safe_name = Path(file.filename).name
    if Path(safe_name).suffix.lower() != ".apk":
        await file.close()
        raise HTTPException(
            status_code=400,
            detail="Invalid file extension. Only .apk files are accepted.",
        )

    temp_path: Path | None = None
    total_bytes = 0
    first_chunk = True

    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            prefix=TEMP_FILE_PREFIX,
            suffix=".apk",
            delete=False,
        ) as tmp_file:
            temp_path = Path(tmp_file.name)

            while True:
                chunk = await file.read(UPLOAD_CHUNK_SIZE)
                if not chunk:
                    break

                if first_chunk:
                    first_chunk = False
                    if not chunk.startswith(ZIP_MAGIC_HEADER):
                        raise HTTPException(
                            status_code=400,
                            detail="Invalid APK content: file does not start with a valid ZIP/APK header.",
                        )

                total_bytes += len(chunk)
                if total_bytes > MAX_UPLOAD_SIZE_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Uploaded APK exceeds maximum allowed size ({MAX_UPLOAD_SIZE_BYTES} bytes).",
                    )

                tmp_file.write(chunk)

        if total_bytes == 0:
            raise HTTPException(status_code=400, detail="Uploaded APK file is empty.")

        report = await run_in_threadpool(analyze_apk, str(temp_path))
        # Preserve original uploaded filename in metadata instead of random temp filename
        report["metadata"]["file_name"] = safe_name
        report["metadata"]["file_path"] = safe_name
        return report

    except HTTPException:
        raise
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except OSError as exc:
        raise HTTPException(status_code=500, detail=f"Server file I/O error: {exc}") from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Unexpected analysis failure: {exc}") from exc
    finally:
        await file.close()
        _cleanup_temp_file(temp_path)


@app.get("/api/timeline/demo")
def get_demo_timeline() -> dict:
    try:
        return load_demo_timeline()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/timeline")
async def generate_timeline_from_upload(file: UploadFile = File(...)) -> dict:
    if not file or not file.filename:
        raise HTTPException(status_code=400, detail="No JSON or CSV evidence file provided.")

    safe_name = Path(file.filename).name
    if Path(safe_name).suffix.lower() not in {".json", ".csv"}:
        await file.close()
        raise HTTPException(
            status_code=400,
            detail="Invalid file extension. Only .json and .csv timeline files are accepted.",
        )

    chunks: list[bytes] = []
    total_bytes = 0
    try:
        while True:
            chunk = await file.read(UPLOAD_CHUNK_SIZE)
            if not chunk:
                break
            total_bytes += len(chunk)
            if total_bytes > MAX_TIMELINE_UPLOAD_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail=(
                        f"Uploaded timeline file exceeds maximum allowed size "
                        f"({MAX_TIMELINE_UPLOAD_BYTES} bytes)."
                    ),
                )
            chunks.append(chunk)

        payload = b"".join(chunks)
        return build_timeline_from_bytes(
            payload,
            safe_name,
            data_origin="uploaded_dataset",
        )
    except HTTPException:
        raise
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        await file.close()