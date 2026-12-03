"""Shop service — demo target for the Reachability Auditor.

Deliberately contains one REACHABLE path (pyaml-lite.load_payload via an HTTP
route) and one NOT_REACHABLE symbol (httpx-util.encode_query_component only
referenced in a test helper and dead code).
"""

from flask import Flask, request, jsonify
import pyaml_lite
from pyaml_lite import loader

app = Flask(__name__)


@app.route("/api/import", methods=["POST"])
def import_manifest():
    # entrypoint: HTTP route handles untrusted body
    raw = request.get_data(as_text=True)
    data = pyaml_lite.load_payload(raw)   # -> calls yaml_unsafe_load internally
    return jsonify({"items": data.get("items", [])})


@app.route("/healthz")
def healthz():
    return "ok"


if __name__ == "__main__":
    app.run(port=8080)
