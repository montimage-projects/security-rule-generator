# Benign look-alike: a plain Flask 0.12 REST API (same stack as Ares, Werkzeug Server header) with JSON heartbeats,
# a /report form endpoint and an /upload endpoint.
from flask import Flask, request, jsonify
app = Flask(__name__)

@app.route("/api/v1/devices/<dev>/heartbeat", methods=["POST"])
def heartbeat(dev):
    return jsonify(ok=True, device=dev, next=2)

@app.route("/api/v1/report", methods=["POST"])
def report():
    return ""

@app.route("/api/v1/upload", methods=["POST"])
def upload():
    return jsonify(files=list(request.files.keys()))

@app.route("/api/v1/items")
def items():
    return jsonify(items=[1, 2, 3])

app.run(host="0.0.0.0", port=8080, debug=False, threaded=True)
