"""SecureShip demo app -- INTENTIONALLY VULNERABLE version.

This is the "before" version used in the demo. It contains two problems that
Bandit will catch (shell=True command injection, debug=True), and the
requirements.txt pins old libraries that pip-audit and Trivy will catch.
The fixed version lives in demo/fixed/.
"""
import os
import subprocess

import requests
from flask import Flask, jsonify, request

app = Flask(__name__)

# In-memory "database" -- fine for a class demo.
NOTES = []


@app.get("/health")
def health():
    """Used by the Jenkins deploy stage to confirm the container is up."""
    return jsonify(status="ok", version=os.environ.get("APP_VERSION", "dev"))


@app.get("/notes")
def list_notes():
    return jsonify(NOTES)


@app.post("/notes")
def add_note():
    data = request.get_json(silent=True) or {}
    text = str(data.get("text", "")).strip()
    if not text:
        return jsonify(error="text is required"), 400
    note = {"id": len(NOTES) + 1, "text": text}
    NOTES.append(note)
    return jsonify(note), 201


@app.get("/disk")
def disk_usage():
    """Report disk usage of a folder.

    VULNERABLE: user input goes straight into a shell command.
    Try:  /disk?path=/tmp;cat /etc/passwd
    Bandit flags this as B602 (HIGH severity).
    """
    path = request.args.get("path", "/tmp")
    output = subprocess.check_output(f"du -sh {path}", shell=True, text=True)
    return jsonify(result=output.strip())


@app.get("/upstream")
def upstream():
    """Checks whether an upstream service is reachable (uses `requests`)."""
    url = os.environ.get("UPSTREAM_URL", "https://example.com")
    try:
        r = requests.get(url, timeout=3)
        return jsonify(url=url, status=r.status_code)
    except requests.RequestException as exc:
        return jsonify(url=url, error=str(exc)), 502


if __name__ == "__main__":
    # VULNERABLE: debug=True exposes the Werkzeug debugger (remote code
    # execution). Bandit flags this as B201 (HIGH severity).
    app.run(debug=True)
