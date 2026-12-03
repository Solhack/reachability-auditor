"""Analytics API — a second demo repo with NO vulnerable dependencies.

Exercises the multi-repo path and the "package not in advisory set" short-circuit:
the dep-map shows requests/flask, neither of which appears in the fixtures, so no
tokens or issue comments are spent on it.
"""

from flask import Flask, jsonify
import requests

app = Flask(__name__)


@app.route("/summary")
def summary():
    r = requests.get("https://example.com/stats", timeout=5)
    return jsonify({"n": len(r.json().get("items", []))})


if __name__ == "__main__":
    app.run(port=8081)
