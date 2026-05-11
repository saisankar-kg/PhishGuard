"""
PhishGuard backend — Flask API
Runs on http://127.0.0.1:5000 by default.
"""

from flask import Flask, request, jsonify
from flask_cors import CORS
from detector import analyse

app = Flask(__name__)

# Allow requests from Chrome extensions (chrome-extension://*) and localhost!
CORS(app, origins=[
    "http://localhost",
    "http://127.0.0.1",
    "null",            # Chrome extensions send Origin: null!
])


@app.route("/ping", methods=["GET"])
def ping():
    """Health check — extension uses this to verify the backend is up."""
    return jsonify({"status": "ok", "service": "PhishGuard"})


@app.route("/predict", methods=["POST"])
def predict():
    """
    Expects:  { "url": "https://example.com" }
    Returns:  { "url": "...", "score": 42, "label": "suspicious",
                "reasons": [...], "features": {...} }
    """
    data = request.get_json(silent=True)

    if not data or "url" not in data:
        return jsonify({"error": "Missing 'url' field in request body"}), 400

    url = data["url"].strip()
    if not url:
        return jsonify({"error": "URL cannot be empty"}), 400

    result = analyse(url)

    if "error" in result:
        return jsonify(result), 422

    return jsonify(result)


@app.route("/batch", methods=["POST"])
def batch():
    """
    Analyse multiple URLs in one request.
    Expects:  { "urls": ["https://...", "https://..."] }
    Returns:  { "results": [ {...}, {...} ] }
    """
    data = request.get_json(silent=True)

    if not data or "urls" not in data:
        return jsonify({"error": "Missing 'urls' field"}), 400

    urls = data["urls"]
    if not isinstance(urls, list) or len(urls) == 0:
        return jsonify({"error": "'urls' must be a non-empty list"}), 400

    if len(urls) > 20:
        return jsonify({"error": "Max 20 URLs per batch request"}), 400

    results = [analyse(url) for url in urls]
    return jsonify({"results": results})


if __name__ == "__main__":
    print("PhishGuard backend running at http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=True)
