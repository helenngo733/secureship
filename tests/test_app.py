"""Unit tests for the SecureShip app. Run with: pytest"""
import pytest

from app.app import NOTES, app


@pytest.fixture
def client():
    app.config["TESTING"] = True
    NOTES.clear()
    with app.test_client() as c:
        yield c


def test_health_returns_ok(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json()["status"] == "ok"


def test_notes_start_empty(client):
    assert client.get("/notes").get_json() == []


def test_add_note(client):
    resp = client.post("/notes", json={"text": "patch the server"})
    assert resp.status_code == 201
    assert resp.get_json() == {"id": 1, "text": "patch the server"}
    assert len(client.get("/notes").get_json()) == 1


def test_add_note_requires_text(client):
    resp = client.post("/notes", json={"text": "   "})
    assert resp.status_code == 400
