from flask import Flask, request, jsonify, render_template
import requests
import base64

app = Flask(__name__)

API_KEY = "c349c8f70d3a563ac0aa047d12ba1a15935b658cceab90a1221f31fd55efaf5e"

@app.route("/")
def home():
    return render_template("index.html")

def get_url_stats(url):
    """Fetch URL report from VirusTotal and return the stats dictionary."""
    if not url.startswith("http"):
        url = "http://" + url

    # Encode URL in base64 (no padding)
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")

    headers = {"x-apikey": API_KEY}
    api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"

    response = requests.get(api_url, headers=headers)
    if response.status_code != 200:
        return {"error": f"VirusTotal API error: {response.status_code}"}

    data = response.json()
    stats = data["data"]["attributes"]["last_analysis_stats"]
    return stats

@app.route("/check_url", methods=["POST"])
def check_url():
    url = request.form.get("url")
    if not url:
        return jsonify({"error": "No URL provided"}), 400

    stats = get_url_stats(url)
    if "error" in stats:
        return jsonify({"error": stats["error"]}), 500

    # Decide if the URL is safe (no malicious flags)
    is_safe = stats.get("malicious", 0) == 0

    return jsonify({
        "harmless": stats.get("harmless", 0),
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "undetected": stats.get("undetected", 0),
        "safe": is_safe,
        "redirect_url": url if is_safe else ""
    })

if __name__ == "__main__":
    app.run(debug=True)
