"""Flask web application for local machine-learning phishing URL detection."""
from pathlib import Path
import re
import joblib
import pandas as pd
from flask import Flask, jsonify, render_template, request
from features import extract_features
from train_model import MODEL_PATH, train

app = Flask(__name__)


def get_model_bundle():
    if not MODEL_PATH.exists():
        train(save=True)
    return joblib.load(MODEL_PATH)


BUNDLE = get_model_bundle()
MODEL = BUNDLE["model"]
FEATURE_NAMES = BUNDLE["feature_names"]
METRICS = BUNDLE["metrics"]


def inspect_url(raw_url):
    value = (raw_url or "").strip()
    if not value or len(value) > 2048:
        raise ValueError("Enter a URL between 1 and 2,048 characters.")
    candidate = value if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value) else "http://" + value
    features = extract_features(candidate)
    frame = pd.DataFrame([[features[name] for name in FEATURE_NAMES]], columns=FEATURE_NAMES)
    prediction = int(MODEL.predict(frame)[0])
    probabilities = MODEL.predict_proba(frame)[0]
    confidence = float(probabilities[prediction])
    signals = []
    if features["has_ip_address"]:
        signals.append("The hostname is an IP address rather than a familiar domain name.")
    if features["has_at_symbol"]:
        signals.append("The URL contains an @ symbol, which can hide the actual destination.")
    if features["has_punycode"]:
        signals.append("The hostname contains punycode, which can be used for look-alike domains.")
    if features["is_shortener"]:
        signals.append("The URL uses a link-shortening service, so the final destination is hidden.")
    if features["suspicious_word_count"]:
        signals.append("The URL contains words often used in account, payment, or verification lures.")
    if features["subdomain_count"] >= 3:
        signals.append("The hostname contains several subdomain levels.")
    if not features["uses_https"]:
        signals.append("The URL does not use HTTPS.")
    if features["brand_mentioned"] and not features["brand_in_domain"]:
        signals.append("A well-known brand name appears outside the main domain name.")
    if not signals:
        signals.append("No obvious high-risk URL patterns were found in the inspected features.")
    return {
        "url": value,
        "prediction": "Phishing" if prediction else "Likely legitimate",
        "label": prediction,
        "confidence": round(confidence * 100, 1),
        "signals": signals,
        "features": features,
        "warning": "This is a machine-learning estimate, not a guarantee. Do not enter passwords or payment details on a site you do not trust.",
    }


@app.get("/")
def home():
    return render_template("index.html", metrics=METRICS)


@app.post("/api/analyze")
def analyze():
    payload = request.get_json(silent=True) or request.form
    try:
        result = inspect_url(payload.get("url", ""))
        return jsonify(result)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.get("/api/health")
def health():
    return jsonify({"status": "ok", "model": "Random Forest", "dataset_records": METRICS["dataset_size"]})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
