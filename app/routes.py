"""
Flask Routes
Handles HTTP requests for the phishing email detector.
"""
import os
import traceback
from flask import Blueprint, render_template, request, jsonify

from app.parser.email_parser import parse_email_input
from app.extraction.observable_extractor import extract_all
from app.features.feature_engineering import extract_features
from app.ml.predictor import predict

main_bp = Blueprint("main", __name__)


@main_bp.route("/")
def index():
    """Serve the homepage."""
    return render_template("index.html")


@main_bp.route("/analyze", methods=["POST"])
def analyze():
    """
    Analyze an email for phishing indicators.
    Accepts either:
        - JSON body with 'email_text' field
        - Form data with 'email_text' field
        - File upload with 'eml_file' field
    """
    try:
        email_text = None
        file_bytes = None

        # Check for file upload
        if "eml_file" in request.files:
            eml_file = request.files["eml_file"]
            if eml_file.filename and eml_file.filename.endswith(".eml"):
                file_bytes = eml_file.read()

        # Check for text input
        if not file_bytes:
            if request.is_json:
                email_text = request.json.get("email_text", "")
            else:
                email_text = request.form.get("email_text", "")

        if not email_text and not file_bytes:
            return jsonify({"error": "No email text or .eml file provided."}), 400

        parsed = parse_email_input(text=email_text, file_bytes=file_bytes)
        if not parsed.get("body", "").strip():
            return jsonify({"error": "Could not extract any text from the input."}), 400

        full_text = f"{parsed.get('subject', '')} {parsed.get('body', '')}"
        observables = extract_all(full_text)

        features = extract_features(parsed, observables)

        # Step 4: Predict (with domain-aware rule-based overrides)
        prediction = predict(
            features["vector"],
            feature_details=features["details"],
            domain_analysis=observables.get("domain_analysis", {}),
        )

        domain_analysis = observables.get("domain_analysis", {})
        response = {
            "success": True,
            "email_info": {
                "sender": parsed.get("sender", "N/A"),
                "subject": parsed.get("subject", "N/A"),
                "body_preview": parsed.get("body", "")[:300] + ("..." if len(parsed.get("body", "")) > 300 else ""),
            },
            "observables": {
                "urls": observables["urls"],
                "domains": observables["domains"],
                "ips": observables["ips"],
                "url_count": observables["url_count"],
                "ip_in_url": observables["ip_in_url"],
                "domain_analysis": {
                    "trusted": domain_analysis.get("trusted", []),
                    "suspicious": domain_analysis.get("suspicious", []),
                    "details": domain_analysis.get("details", []),
                },
            },
            "features": features["details"],
            "prediction": prediction,
        }

        return jsonify(response)

    except FileNotFoundError as e:
        return jsonify({
            "error": str(e),
            "hint": "Please train the model first by running: python -m app.ml.train_model",
        }), 503

    except Exception as e:
        traceback.print_exc()
        return jsonify({"error": f"Analysis failed: {str(e)}"}), 500


@main_bp.route("/health")
def health():
    """Health check endpoint for deployment."""
    return jsonify({"status": "ok", "service": "Phishing Email Detector"})
