# CargoForensics — Phone File & App Check 😊

**HACKDEFEND '26 — Task 2 (PS2)**

*Time list tool & Android app safety check*

CargoForensics is a small tool. It looks inside Android app files (APK) and event lists. It only shows real facts from the file. It does not guess or call an app a virus.

---

## What It Can Do

### 1. App File Check (`apk_inspector.py`)

* App name, package name, permissions, and file ID code.
* Android version, screens, background jobs, and open or closed parts.
* Code blocks and which part calls another block .
* Simple rules: `BD-001` (phone ID check) and `BD-002` (place check).
* Sign check (`v1`, `v2`, `v3`) and ID card info (`v4` cannot be checked without its extra file).
* Web links, IP numbers, and site names from the file.

### 2. Time List Tool (`backend/timeline_builder.py`)

* Reads `.json` and `.csv` files.
* Changes time to one shared time (UTC) and keeps the old time too.
* Puts missing or bad times in a separate list. It never makes up a time.
* Marks copy rows, but does not delete them.
* Comes with a fake **DEMO DATA** file.

---

## Tools Used

* Python 3.13, Androguard 4.1.4, FastAPI, Uvicorn
* React 19, Vite 6
* Simple Python test files (no Android SDK needed)

---

## Folders

```text
├── apk_inspector.py      # Main app check tool
├── backend/
│   ├── api.py            # Web server
│   └── timeline_builder.py
├── frontend/             # Website
├── samples/
│   ├── apks/             # Sample app files
│   └── timeline/         # Fake demo files
└── tests/                # Test files

```

---

## How to Run on Your PC

### 1. Start the server (in main folder)

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install androguard==4.1.4 fastapi uvicorn python-multipart
uvicorn backend.api:app --host 127.0.0.1 --port 8000

```

### 2. Start the website

```powershell
cd frontend
npm install
npm run dev

```

Open **`[http://127.0.0.1:5173](http://127.0.0.1:5173)`** in your browser.

### 3. Run from command line

```powershell
python apk_inspector.py samples/apks/HelloWorldSelfAware-1.1.0-android.apk
python apk_inspector.py samples/apks/test_c2_fixture.apk

```

---

## Good to Know

* **Fake data:** The files in `samples/timeline/` are made up for demos. They are not from a real phone.
* **No live run:** The tool does not run the app. It does not give a final "malware" label.
* **Website limits:** Sign cards and web link checks show in the command line. The `v0.1` website shows basic app checks and the time list. 🚀
