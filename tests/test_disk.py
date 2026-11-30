"""Extra tests added with the fix. Copy into tests/ for the "after" commit."""
import pytest

from app.app import app


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c


def test_disk_allows_listed_path(client):
    resp = client.get("/disk?path=/tmp")
    assert resp.status_code == 200


def test_disk_blocks_command_injection(client):
    resp = client.get("/disk?path=/tmp;cat /etc/passwd")
    assert resp.status_code == 400
    assert "not allowed" in resp.get_json()["error"]
