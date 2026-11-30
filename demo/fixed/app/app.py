"""SecureShip demo app -- FIXED version.

Copy this over app/app.py for the "after" commit in the demo.
Changes vs. the vulnerable version:
  * /disk no longer uses shell=True and only accepts allow-listed folders
  * debug mode is gone (gunicorn runs the app in the container)
"""
import os
import subprocess

import requests
from flask import Flask, jsonify, request

app = Flask(__name__)

NOTES = []

# Only these folders may be checked. Anything else is rejected.
ALLOWED_PATHS = {"/tmp", "/app", "/var/log"}


@app.get("/health")
def health():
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
    path = request.args.get("path", "/tmp")
    if path not in ALLOWED_PATHS:
        return jsonify(error=f"path not allowed: {path}"), 400
    # List form + no shell: the path is passed as ONE argument, so
    # characters like ; | & are never interpreted by a shell.
    result = subprocess.run(  # nosec B603 - fixed args, allow-listed input
        ["du", "-sh", path], capture_output=True, text=True, check=False
    )
    return jsonify(result=result.stdout.strip())


@app.get("/upstream")
def upstream():
    url = os.environ.get("UPSTREAM_URL", "https://example.com")
    try:
        r = requests.get(url, timeout=3)
        return jsonify(url=url, status=r.status_code)
    except requests.RequestException as exc:
        return jsonify(url=url, error=str(exc)), 502
