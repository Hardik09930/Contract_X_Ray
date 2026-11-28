"""Flask application for Contract X-Ray.

Run locally with:
    flask --app app run

Run on Render with:
    gunicorn app:app

For persistent SQLite storage on a Render paid service with a mounted disk, set:
    CONTRACT_XRAY_DB=/var/data/contract_xray.db

The app does not permanently save uploaded contract files. Files are processed in
an operating-system temporary directory and removed immediately after scanning.
"""

from __future__ import annotations

import logging
import os
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from flask import Flask, jsonify, request, send_from_directory
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

import database
import engine


BASE_DIR = Path(__file__).resolve().parent
MAX_UPLOAD_SIZE = 15 * 1024 * 1024  # 15 MB
ALLOWED_PDF_EXTENSIONS = {".pdf"}
ALLOWED_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tif", ".tiff"}
ALLOWED_EXTENSIONS = ALLOWED_PDF_EXTENSIONS | ALLOWED_IMAGE_EXTENSIONS


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_SIZE
app.config["JSON_SORT_KEYS"] = False

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
logger = logging.getLogger("contract_xray")


# Create the database table when the Flask application starts.
try:
    database.initialize_database()
except Exception:
    logger.exception("Could not initialize the Contract X-Ray database.")
    raise


# ---------------------------------------------------------------------------
# Small helper functions
# ---------------------------------------------------------------------------


def get_request_value(name: str, default: str = "") -> str:
    """Read a value from either a JSON request or a form submission."""
    json_data = request.get_json(silent=True)
    if isinstance(json_data, dict) and name in json_data:
        value = json_data.get(name)
    else:
        value = request.form.get(name, default)

    if value is None:
        return default
    return str(value).strip()


def make_error(message: str, status_code: int = 400):
    """Return errors in one predictable JSON format for the frontend."""
    return jsonify({"success": False, "error": message}), status_code


def get_company_name() -> str:
    """Get the optional company name supplied by the user."""
    return get_request_value("company_name")[:100]


def validate_uploaded_file(uploaded_file):
    """Check the file extension and basic file format before processing."""
    if uploaded_file is None or not uploaded_file.filename:
        raise ValueError("Please choose a PDF or screenshot to upload.")

    safe_name = secure_filename(uploaded_file.filename)
    extension = Path(safe_name).suffix.lower()

    if extension not in ALLOWED_EXTENSIONS:
        raise ValueError("Unsupported file type. Upload a PDF or an image file.")

    # Save to a temporary file; it is deleted after the analysis request ends.
    temporary_file = tempfile.NamedTemporaryFile(
        prefix="contract_xray_",
        suffix=extension,
        delete=False,
    )
    temporary_path = Path(temporary_file.name)
    temporary_file.close()

    try:
        uploaded_file.save(temporary_path)

        if not temporary_path.is_file() or temporary_path.stat().st_size == 0:
            raise ValueError("The uploaded file is empty.")

        if temporary_path.stat().st_size > MAX_UPLOAD_SIZE:
            raise ValueError("File is too large. The maximum upload size is 15 MB.")

        if extension in ALLOWED_PDF_EXTENSIONS:
            with temporary_path.open("rb") as file_handle:
                if not file_handle.read(5).startswith(b"%PDF-"):
                    raise ValueError("The uploaded file does not appear to be a valid PDF.")
            source_type = "pdf"
        else:
            try:
                from PIL import Image

                with Image.open(temporary_path) as image:
                    image.verify()
            except ImportError as exc:
                raise RuntimeError(
                    "Screenshot scanning is not configured. Install Pillow to enable image uploads."
                ) from exc
            except Exception as exc:
                raise ValueError("The uploaded image is invalid or cannot be opened.") from exc

            source_type = "image"

        return temporary_path, source_type, safe_name

    except Exception:
        temporary_path.unlink(missing_ok=True)
        raise


def analyze_uploaded_file(uploaded_file, company_name: str) -> tuple[dict, str, str]:
    """Extract text from a temporary upload and analyze its contents."""
    temporary_path = None
    try:
        temporary_path, source_type, source_name = validate_uploaded_file(uploaded_file)

        if source_type == "pdf":
            contract_text = engine.extract_text_from_pdf(temporary_path)
        else:
            contract_text = engine.extract_text_from_image(temporary_path)

        result = engine.analyze_contract(contract_text, company_name)
        return result, source_type, source_name
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def analyze_contract_url(url: str, company_name: str) -> tuple[dict, str, str]:
    """Read and analyze the contents of a public web page or PDF URL."""
    if not url:
        raise ValueError("Please enter a website URL.")

    parsed_url = urlsplit(url)
    if parsed_url.scheme not in {"http", "https"} or not parsed_url.hostname:
        raise ValueError("Enter a complete URL starting with http:// or https://.")

    contract_text = engine.extract_text_from_url(url)
    result = engine.analyze_contract(contract_text, company_name)
    source_name = parsed_url.hostname[:255]
    return result, "url", source_name


def save_analysis_result(result: dict, source_type: str, source_name: str):
    """Save the analysis result and attach its database ID."""
    scan_id = database.save_scan(
        result=result,
        source_type=source_type,
        source_name=source_name,
    )
    result["scan_id"] = scan_id
    result["success"] = True
    result["source_type"] = source_type
    result["source_name"] = source_name
    return result


# ---------------------------------------------------------------------------
# Web pages
# ---------------------------------------------------------------------------


@app.get("/")
def home():
    """Open the main dashboard."""
    return send_from_directory(BASE_DIR, "index.html")


@app.get("/style.css")
def stylesheet():
    """Serve the single CSS file used by the dashboard."""
    return send_from_directory(BASE_DIR, "style.css", mimetype="text/css")


# ---------------------------------------------------------------------------
# API routes
# ---------------------------------------------------------------------------


@app.get("/api/health")
def health_check():
    """Health check for Render and local testing, including optional features."""
    feature_status = engine.get_dependency_status()
    missing_features = [name for name, available in feature_status.items() if not available]

    return jsonify({
        "success": True,
        "status": "running",
        "project": "Contract X-Ray",
        "features": feature_status,
        "missing_features": missing_features,
    })


@app.post("/api/analyze")
def analyze():
    """Analyze an uploaded PDF/image or a public web-page URL.

    Upload form fields:
        file: PDF or screenshot
        company_name: optional company name

    URL form or JSON fields:
        url: public website or PDF URL
        company_name: optional company name
    """
    uploaded_file = request.files.get("file")
    url = get_request_value("url")
    company_name = get_company_name()

    try:
        if uploaded_file and uploaded_file.filename:
            result, source_type, source_name = analyze_uploaded_file(
                uploaded_file,
                company_name,
            )
        elif url:
            result, source_type, source_name = analyze_contract_url(url, company_name)
        else:
            return make_error("Upload a PDF/screenshot or enter a website URL.")

        response_data = save_analysis_result(result, source_type, source_name)
        return jsonify(response_data), 200

    except ValueError as exc:
        return make_error(str(exc), 400)
    except RuntimeError as exc:
        return make_error(str(exc), 503)
    except Exception:
        logger.exception("Unexpected error while analyzing a contract.")
        return make_error("The contract could not be analyzed. Please try another file or URL.", 500)


@app.get("/api/history")
def scan_history():
    """Return the latest saved scans for the dashboard history list."""
    try:
        limit_value = request.args.get("limit", default="20")
        try:
            limit = int(limit_value)
        except (TypeError, ValueError):
            limit = 20

        history = database.get_scan_history(limit)
        return jsonify({"success": True, "history": history})
    except Exception:
        logger.exception("Could not load scan history.")
        return make_error("Scan history is temporarily unavailable.", 500)


@app.get("/api/history/<int:scan_id>")
def get_scan_details(scan_id: int):
    """Return the complete result for one saved scan."""
    try:
        scan = database.get_scan_by_id(scan_id)
        if scan is None:
            return make_error("Scan not found.", 404)
        scan["success"] = True
        return jsonify(scan)
    except Exception:
        logger.exception("Could not load scan %s.", scan_id)
        return make_error("Could not load this scan.", 500)


@app.delete("/api/history/<int:scan_id>")
def remove_scan(scan_id: int):
    """Delete one saved scan from the local history database."""
    try:
        deleted = database.delete_scan(scan_id)
        if not deleted:
            return make_error("Scan not found.", 404)
        return jsonify({"success": True, "message": "Scan deleted."})
    except Exception:
        logger.exception("Could not delete scan %s.", scan_id)
        return make_error("Could not delete this scan.", 500)


# ---------------------------------------------------------------------------
# Error responses
# ---------------------------------------------------------------------------


@app.errorhandler(RequestEntityTooLarge)
def handle_large_upload(_error):
    return make_error("File is too large. The maximum upload size is 15 MB.", 413)


@app.errorhandler(404)
def handle_not_found(_error):
    # Keep unknown API requests in JSON format; regular pages get a short message.
    if request.path.startswith("/api/"):
        return make_error("API route not found.", 404)
    return "Page not found.", 404


@app.errorhandler(500)
def handle_server_error(_error):
    logger.exception("A server error occurred.")
    return make_error("An unexpected server error occurred.", 500)


if __name__ == "__main__":
    # Debug mode is useful locally but should remain disabled on Render.
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), debug=False)
