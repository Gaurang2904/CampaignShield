"""
CampaignShield Flask REST API — DB-free version
All data loaded from data/processed/latest_result.json and data/reports/
"""

import os, sys, uuid, json, threading
from datetime import datetime
from pathlib import Path

from flask import Flask, request, jsonify, send_file, abort
from flask_cors import CORS
from dotenv import load_dotenv

load_dotenv()

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

UPLOAD_DIR  = Path(ROOT) / "data" / "uploads"
REPORTS_DIR = Path(ROOT) / "data" / "reports"
PROCESSED   = Path(ROOT) / "data" / "processed"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

app = Flask(__name__, static_folder=os.path.join(ROOT, "website"), static_url_path="")
CORS(app)

_job_status: dict[str, dict] = {}


# ── Helpers ────────────────────────────────────────────────────────────────

def _load_latest() -> dict:
    p = PROCESSED / "latest_result.json"
    if p.exists():
        return json.loads(p.read_text())
    return {}


def _set_status(job_id, phase, msg, done=False, error=""):
    _job_status[job_id] = {
        "job_id": job_id, "phase": phase, "message": msg,
        "done": done, "error": error,
        "updated_at": datetime.utcnow().isoformat() + "Z",
    }


def _run_thread(job_id: str, csv_path: str, sample: int):
    import importlib.util
    def load(n, p):
        s = importlib.util.spec_from_file_location(n, p)
        m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m

    SRC = os.path.join(ROOT, "src")
    try:
        _set_status(job_id, 1, "Ingesting flows...")
        ingest = load("ingest", os.path.join(SRC, "01_ingest.py"))
        flows_df = ingest.ingest_csv_to_df(csv_path, sample=sample)

        _set_status(job_id, 2, "Running pipeline...")
        pipeline = load("pipeline", os.path.join(SRC, "pipeline.py"))
        pipeline.run_pipeline(job_id, flows_df, demo=False)
        _set_status(job_id, 9, "Done.", done=True)
    except Exception as e:
        _set_status(job_id, -1, "Failed.", done=True, error=str(e))


# ── Routes ─────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return send_file(os.path.join(ROOT, "website", "index.html"))


@app.route("/api/upload", methods=["POST"])
def upload():
    if "file" not in request.files:
        return jsonify({"error": "No file"}), 400
    f = request.files["file"]
    ext = Path(f.filename).suffix.lower()
    if ext not in {".zip", ".csv", ".binetflow", ".log"}:
        return jsonify({"error": f"Unsupported: {ext}"}), 400
    job_id = str(uuid.uuid4())
    dest = UPLOAD_DIR / f"{job_id}{ext}"
    f.save(str(dest))
    _set_status(job_id, 0, "Uploaded.")
    return jsonify({"job_id": job_id, "path": str(dest)}), 201


@app.route("/api/run/<job_id>", methods=["POST"])
def run_job(job_id: str):
    body   = request.get_json(silent=True) or {}
    sample = int(body.get("sample", 50000))
    uploads = list(UPLOAD_DIR.glob(f"{job_id}*"))
    if not uploads:
        return jsonify({"error": "No uploaded file for this job"}), 404
    csv_path = str(uploads[0])
    _set_status(job_id, 0, "Queued...")
    threading.Thread(target=_run_thread, args=(job_id, csv_path, sample), daemon=True).start()
    return jsonify({"job_id": job_id, "status": "started"}), 202


@app.route("/api/run/demo", methods=["POST"])
def run_demo():
    import importlib.util
    def load(n, p):
        s = importlib.util.spec_from_file_location(n, p)
        m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m

    job_id = f"demo-{uuid.uuid4().hex[:8]}"
    SRC    = os.path.join(ROOT, "src")

    def _demo():
        try:
            _set_status(job_id, 0, "Generating demo flows...")
            gen      = load("gen",      os.path.join(SRC, "demo_generator.py"))
            pipeline = load("pipeline", os.path.join(SRC, "pipeline.py"))
            flows_df = gen.generate_demo_flows(40000)
            pipeline.run_pipeline(job_id, flows_df, demo=True)
            _set_status(job_id, 9, "Done.", done=True)
        except Exception as e:
            _set_status(job_id, -1, "Failed.", done=True, error=str(e))

    threading.Thread(target=_demo, daemon=True).start()
    return jsonify({"job_id": job_id, "status": "started"}), 202


@app.route("/api/status/<job_id>")
def status(job_id: str):
    return jsonify(_job_status.get(job_id, {"job_id": job_id, "done": False, "phase": 0, "message": "Unknown"}))


@app.route("/api/result")
def latest_result():
    data = _load_latest()
    if not data:
        return jsonify({"error": "No results yet"}), 404
    return jsonify(data)


@app.route("/api/campaigns")
def list_campaigns():
    data = _load_latest()
    return jsonify(data.get("campaigns", []))


@app.route("/api/report/latest")
def report_latest():
    fmt = request.args.get("format", "json").lower()
    files = sorted(REPORTS_DIR.glob(f"*_report.{fmt}"),
                   key=lambda f: f.stat().st_mtime, reverse=True)
    if not files:
        abort(404)
    mime = "application/json" if fmt == "json" else "application/pdf"
    return send_file(str(files[0]), mimetype=mime, as_attachment=True,
                     download_name=files[0].name)


@app.route("/api/report/<job_id>")
@app.route("/api/report/<int:job_id>")   # catch old integer-style URLs too
def report_by_job(job_id):
    try:
        fmt = request.args.get("format", "json").lower()
        if fmt not in ("json", "pdf"):
            fmt = "json"
        # Try exact match first, then fall back to most recent
        exact = REPORTS_DIR / f"{job_id}_report.{fmt}"
        if exact.exists():
            p = exact
        else:
            files = sorted(REPORTS_DIR.glob(f"*_report.{fmt}"),
                           key=lambda f: f.stat().st_mtime, reverse=True)
            if not files:
                return jsonify({"error": "No reports found. Run the pipeline first."}), 404
            p = files[0]
        mime = "application/json" if fmt == "json" else "application/pdf"
        return send_file(str(p.resolve()), mimetype=mime,
                         as_attachment=True, download_name=p.name)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
