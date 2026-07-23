"""
Prediction Module (v3 — Domain-Aware)
- Rule-based overrides for obvious safe cases
- Domain trust/suspicion awareness
- NO over-aggressive URL + keyword auto-phishing
- Thresholds: 0-40 Safe, 40-70 Suspicious, 70-100 Phishing
- Clear reasoning for every verdict
"""
import os
import numpy as np
import joblib

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Global model, scaler, and weights cache
_model = None
_scaler = None
_weights = None


def load_model():
    """Load the trained model, scaler, and feature weights into memory (cached)."""
    global _model, _scaler, _weights

    if _model is not None and _scaler is not None:
        return _model, _scaler, _weights

    model_path = os.path.join(PROJECT_ROOT, "models", "phishing_model.pkl")
    scaler_path = os.path.join(PROJECT_ROOT, "models", "scaler.pkl")
    weights_path = os.path.join(PROJECT_ROOT, "models", "feature_weights.pkl")

    if not os.path.exists(model_path):
        raise FileNotFoundError(
            f"Model not found at {model_path}. "
            "Please train the model first: python -m app.ml.train_model"
        )

    if not os.path.exists(scaler_path):
        raise FileNotFoundError(
            f"Scaler not found at {scaler_path}. "
            "Please train the model first: python -m app.ml.train_model"
        )

    _model = joblib.load(model_path)
    _scaler = joblib.load(scaler_path)

    # Load feature weights (optional — backward compatible)
    if os.path.exists(weights_path):
        _weights = joblib.load(weights_path)
    else:
        _weights = None

    return _model, _scaler, _weights


def predict(feature_vector: np.ndarray, feature_details: dict = None,
            domain_analysis: dict = None) -> dict:
    """
    Make a prediction with domain-aware scoring and clear reasoning.

    Args:
        feature_vector: numpy array of shape (1, n_features)
        feature_details: dict of extracted feature values
        domain_analysis: dict from observable_extractor.analyze_domains()

    Returns:
        dict with verdict, probability, reasoning, etc.
    """
    model, scaler, weights = load_model()

    # Scale features and apply weights (matching training pipeline)
    X_scaled = scaler.transform(feature_vector)
    if weights is not None:
        X_scaled = X_scaled * weights

    # Get raw ML prediction
    prediction = model.predict(X_scaled)[0]
    probabilities = model.predict_proba(X_scaled)[0]
    phishing_prob = probabilities[1]
    ml_risk_score = round(phishing_prob * 100, 1)

    # ─── Extract indicator counts ────────────────────────────────────
    if feature_details is None:
        feature_details = {}
    if domain_analysis is None:
        domain_analysis = {}

    num_urls = feature_details.get("number_of_urls", 0)
    num_suspicious = feature_details.get("number_of_suspicious_words", 0)
    suspicious_words = feature_details.get("suspicious_words_found", [])
    ip_in_url = feature_details.get("presence_of_ip_in_url", False)
    sender_mismatch = feature_details.get("sender_domain_mismatch", False)
    num_exclamation = feature_details.get("number_of_exclamation_marks", 0)
    num_uppercase = feature_details.get("number_of_uppercase_words", 0)

    # Domain intelligence
    has_trusted = domain_analysis.get("has_trusted", False)
    has_suspicious = domain_analysis.get("has_suspicious", False)
    trusted_domains = domain_analysis.get("trusted", [])
    suspicious_domains = domain_analysis.get("suspicious", [])
    domain_details = domain_analysis.get("details", [])

    # Collect suspicion flags for reasoning
    suspicion_flags = []
    for detail in domain_details:
        if detail.get("is_suspicious"):
            suspicion_flags.extend(detail.get("flags", []))

    # ─── Rule-Based Score Adjustment ─────────────────────────────────
    adjusted_score = ml_risk_score
    reasons = []
    rule_applied = None

    # ── RULE 1: No URLs + No suspicious words → Force Safe ──
    if num_urls == 0 and num_suspicious == 0:
        rule_applied = "safe_override"
        adjusted_score = min(adjusted_score, 25.0)
        if not sender_mismatch and num_exclamation <= 2:
            adjusted_score = min(adjusted_score, 15.0)
        reasons.append("No URLs and no suspicious keywords detected — classified as Safe.")

    # ── RULE 2: No URLs, few suspicious words → Reduce ──
    elif num_urls == 0 and num_suspicious > 0 and num_suspicious <= 2:
        rule_applied = "low_threat_reduction"
        adjusted_score = min(adjusted_score, max(adjusted_score * 0.7, 20.0))
        reasons.append(f"No URLs found, but {num_suspicious} common keyword(s) detected — risk reduced.")

    # ── RULE 3: Trusted domain detected → Strong risk reduction ──
    #    Legitimate emails from Microsoft, Google, etc. often use words like
    #    "verify", "account", "security" — this should NOT trigger phishing.
    elif has_trusted and not has_suspicious and not ip_in_url:
        rule_applied = "trusted_domain_reduction"
        # Reduce by 40 points, cap at 35% max, floor at 10%
        adjusted_score = max(10.0, adjusted_score - 40.0)
        adjusted_score = min(adjusted_score, 35.0)
        trusted_str = ", ".join(trusted_domains[:3])
        reasons.append(f"Trusted domain detected ({trusted_str}) — risk significantly reduced.")

    # ── RULE 4: Suspicious domain detected → Boost score ──
    elif has_suspicious:
        rule_applied = "suspicious_domain_boost"
        boost = min(30.0, len(suspicious_domains) * 15.0)
        adjusted_score = min(100.0, adjusted_score + boost)
        sus_str = ", ".join(suspicious_domains[:3])
        reasons.append(f"Suspicious domain pattern detected ({sus_str}) — risk increased.")

    # ── RULE 5: IP address directly in URL → Strong phishing signal ──
    if ip_in_url:
        adjusted_score = min(100.0, adjusted_score + 20.0)
        reasons.append("URL contains a raw IP address instead of a domain — strong phishing indicator.")

    # ── RULE 6: Sender domain mismatch → Moderate boost ──
    if sender_mismatch:
        adjusted_score = min(100.0, adjusted_score + 10.0)
        reasons.append("Sender uses a free email domain while claiming to be from a company.")

    # ── RULE 7: Excessive urgency indicators (only boost if already risky) ──
    if num_exclamation > 5 and num_uppercase > 5 and adjusted_score > 30:
        adjusted_score = min(100.0, adjusted_score + 5.0)
        reasons.append("Excessive exclamation marks and UPPERCASE text indicate urgency tactics.")

    # ── RULE 8: Trusted domain + suspicious words is NORMAL ──
    #    Legitimate emails from banks/tech companies use words like "verify", "account", "security"
    if has_trusted and num_suspicious > 0 and not has_suspicious and not ip_in_url:
        if rule_applied != "trusted_domain_reduction":
            # Additional reduction since keywords are expected from legit companies
            adjusted_score = max(10.0, adjusted_score - 15.0)
        reasons.append("Keywords like 'verify'/'account' are normal for legitimate services.")

    # Round final score
    adjusted_score = round(max(0.0, min(100.0, adjusted_score)), 1)

    # ─── Determine Verdict (0-40 / 40-70 / 70-100) ──────────────────
    if adjusted_score < 40:
        verdict = "Safe"
        confidence = "High" if adjusted_score < 20 else "Medium"
    elif adjusted_score < 70:
        verdict = "Suspicious"
        confidence = "Medium"
    else:
        verdict = "Phishing"
        confidence = "High"

    # ─── Build Reasoning ─────────────────────────────────────────────
    if not reasons:
        if verdict == "Safe":
            reasons.append("No significant phishing indicators were detected in this email.")
        elif verdict == "Suspicious":
            reasons.append("Some phishing indicators were found. Exercise caution.")
        else:
            reasons.append("Multiple strong phishing indicators detected. Do NOT interact with this email.")

    # Add domain suspicion flag details
    if suspicion_flags:
        reasons.append("Domain flags: " + "; ".join(suspicion_flags[:4]))

    # Add specific feature callouts
    if suspicious_words:
        reasons.append(f"Keywords found: {', '.join(suspicious_words[:6])}")
    if num_urls > 0:
        reasons.append(f"{num_urls} URL(s) detected in the email body.")

    reasoning = " | ".join(reasons)

    return {
        "verdict": verdict,
        "probability": adjusted_score,
        "ml_probability": ml_risk_score,
        "confidence": confidence,
        "label": int(prediction),
        "reasoning": reasoning,
        "rule_applied": rule_applied,
        "domain_trust": {
            "trusted": trusted_domains,
            "suspicious": suspicious_domains,
            "has_trusted": has_trusted,
            "has_suspicious": has_suspicious,
        },
        "raw_probabilities": {
            "safe": round(probabilities[0] * 100, 2),
            "phishing": round(probabilities[1] * 100, 2),
        },
    }
