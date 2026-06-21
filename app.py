"""
app.py
------
Flask web server for the Phishing URL Detector.
Run with: python3 app.py
Then open http://127.0.0.1:5000
"""

from flask import Flask, render_template, request, jsonify
import joblib
import os
import pandas as pd

from feature_extraction import extract_features, FEATURE_NAMES

MODEL_PATH = "model/phishing_model.pkl"

app = Flask(__name__)

model = None
if os.path.exists(MODEL_PATH):
    model = joblib.load(MODEL_PATH)


def predict_url(url: str):
    if model is None:
        raise RuntimeError("Model not found. Run train_model.py first.")

    feats = extract_features(url)
    X = pd.DataFrame([[feats[name] for name in FEATURE_NAMES]], columns=FEATURE_NAMES)

    pred = model.predict(X)[0]
    proba = model.predict_proba(X)[0]
    confidence = float(max(proba))

    label = "Phishing/Suspicious" if pred == 1 else "Legitimate"
    return {
        "url": url,
        "label": label,
        "is_phishing": bool(pred == 1),
        "confidence": round(confidence * 100, 2),
        "features": feats,
    }


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/predict", methods=["POST"])
def predict():
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()

    if not url:
        return jsonify({"error": "Please enter a URL."}), 400

    try:
        result = predict_url(url)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
