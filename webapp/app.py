"""
Active Directory Audit Report — Flask Web Application
Accepts a ZIP file with the standard Malik audit structure and
returns a professional HTML report.
"""

import os
import sys
import uuid
import zipfile
import tempfile
import shutil
from pathlib import Path
from flask import Flask, request, render_template, send_file, abort, jsonify

# Make sure the parent directory is on the path so we can import ad_audit_parser
sys.path.insert(0, str(Path(__file__).parent.parent))
import ad_audit_parser

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024  # 100 MB max upload


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/upload", methods=["POST"])
def upload():
    if "zipfile" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    f = request.files["zipfile"]
    if not f.filename:
        return jsonify({"error": "Empty filename"}), 400
    if not f.filename.lower().endswith(".zip"):
        return jsonify({"error": "File must be a .zip archive"}), 400

    # Work in a temp directory
    tmpdir = tempfile.mkdtemp(prefix="ad_audit_")
    try:
        zip_path = Path(tmpdir) / "upload.zip"
        f.save(zip_path)

        # Extract ZIP
        extract_dir = Path(tmpdir) / "audit"
        extract_dir.mkdir()
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(extract_dir)

        # Auto-detect audit root (handle ZIPs that wrap content in a subdirectory)
        audit_root = _find_audit_root(extract_dir)

        # Generate report
        report_path = Path(tmpdir) / "report.html"
        ad_audit_parser.generate_html(audit_root, report_path)

        return send_file(
            report_path,
            mimetype="text/html",
            as_attachment=False,
            download_name="AD_Audit_Report.html",
        )

    except zipfile.BadZipFile:
        return jsonify({"error": "Invalid ZIP file"}), 400
    except Exception as e:
        return jsonify({"error": f"Processing error: {str(e)}"}), 500
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def _find_audit_root(extract_dir: Path) -> Path:
    """
    If the ZIP contained a single top-level directory, use that as the root.
    Otherwise use extract_dir directly.
    """
    children = list(extract_dir.iterdir())
    if len(children) == 1 and children[0].is_dir():
        return children[0]
    return extract_dir


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5050))
    app.run(host="0.0.0.0", port=port, debug=False)
