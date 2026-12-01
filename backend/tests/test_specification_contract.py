"""
Backend Specification Contract Test Suite for AegisCI Start Screen.
Covers:
- Repository & branch validation (valid, malformed, not found, branch missing, auth missing)
- Runs API (create 202, active duplicate 409, list 200)
- Monitors API (enabling creates hook, repeated enable creates none, disabling branch behavior, error storage)
- Webhook HMAC-SHA256 signature verification (valid accepted, invalid rejected)
"""

import hashlib
import hmac
import json
import os
import uuid
import pytest
from fastapi.testclient import TestClient
from unittest.mock import MagicMock, patch

from backend.main import app
from backend.database import Base, engine, SessionLocal
from backend.models import Incident, RepoMonitor


@pytest.fixture(scope="module")
def client():
    Base.metadata.create_all(bind=engine)
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def db_session():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 1. Validation Tests (valid, malformed, not found, branch missing, auth missing)
# ---------------------------------------------------------------------------

def test_validate_malformed_repo(client):
    """Malformed repository inputs return 400 with INVALID_REPOSITORY."""
    for bad_repo in ["invalid", "owner/repo/extra", "https://gitlab.com/owner/repo", "", "  "]:
        res = client.post("/api/repositories/validate", json={"repository": bad_repo, "branch": "main"})
        assert res.status_code == 400, f"Expected 400 for {bad_repo}"
        data = res.json()
        assert "error" in data
        assert data["error"]["code"] == "INVALID_REPOSITORY"


def test_validate_malformed_branch(client):
    """Malformed branch inputs return 400 with INVALID_BRANCH."""
    for bad_branch in ["branch name", "br..anch", "br:anch", "-branch", "branch/", "branch.lock"]:
        res = client.post("/api/repositories/validate", json={"repository": "owner/repo", "branch": bad_branch})
        assert res.status_code == 400, f"Expected 400 for {bad_branch}"
        data = res.json()
        assert "error" in data
        assert data["error"]["code"] == "INVALID_BRANCH"


def test_validate_valid_repo_and_branch(client, monkeypatch):
    """When GitHub returns 200 for repo and branch, returns verified data."""
    class MockResp:
        def __init__(self, status_code, data):
            self.status_code = status_code
            self._data = data
            self.text = json.dumps(data)

        def json(self):
            return self._data

    def mock_get(url, headers=None, timeout=None):
        if url.endswith("/branches/main"):
            return MockResp(200, {"name": "main"})
        return MockResp(200, {"private": False, "visibility": "public"})

    monkeypatch.setattr("requests.get", mock_get)

    res = client.post("/api/repositories/validate", json={"repository": "https://github.com/vishwaa55/AegisCI", "branch": "main"})
    assert res.status_code == 200
    data = res.json()
    assert data["repository"] == "vishwaa55/AegisCI"
    assert data["visibility"] == "public"
    assert data["accessible"] is True
    assert data["branch_exists"] is True
    assert "checked_at" in data


def test_validate_tree_url_extracts_branch(client, monkeypatch):
    """A tree URL extracts the branch automatically."""
    class MockResp:
        def __init__(self, status_code, data):
            self.status_code = status_code
            self._data = data
            self.text = json.dumps(data)

        def json(self):
            return self._data

    def mock_get(url, headers=None, timeout=None):
        if url.endswith("/branches/feature-x"):
            return MockResp(200, {"name": "feature-x"})
        return MockResp(200, {"private": False, "visibility": "public"})

    monkeypatch.setattr("requests.get", mock_get)

    res = client.post("/api/repositories/validate", json={"repository": "https://github.com/owner/repo/tree/feature-x"})
    assert res.status_code == 200
    data = res.json()
    assert data["repository"] == "owner/repo"
    assert data["branch_exists"] is True


def test_validate_repo_not_found(client, monkeypatch):
    """When repo is not found on GitHub, returns 404 with NOT_FOUND."""
    class MockResp:
        def __init__(self):
            self.status_code = 404
            self.text = "Not Found"

        def json(self):
            return {"message": "Not Found"}

    monkeypatch.setattr("requests.get", lambda url, headers=None, timeout=None: MockResp())

    res = client.post("/api/repositories/validate", json={"repository": "owner/nonexistent-repo", "branch": "main"})
    assert res.status_code == 404
    data = res.json()
    assert data["error"]["code"] == "NOT_FOUND"


def test_validate_branch_missing(client, monkeypatch):
    """When repo exists but branch does not, returns 404 with BRANCH_NOT_FOUND."""
    class MockResp:
        def __init__(self, status_code, data):
            self.status_code = status_code
            self._data = data
            self.text = json.dumps(data)

        def json(self):
            return self._data

    def mock_get(url, headers=None, timeout=None):
        if "/branches/" in url:
            return MockResp(404, {"message": "Branch not found"})
        return MockResp(200, {"private": False, "visibility": "public"})

    monkeypatch.setattr("requests.get", mock_get)

    res = client.post("/api/repositories/validate", json={"repository": "owner/repo", "branch": "missing-branch"})
    assert res.status_code == 404
    data = res.json()
    assert data["error"]["code"] == "BRANCH_NOT_FOUND"


def test_validate_auth_missing(client, monkeypatch):
    """When GitHub returns 401 and GITHUB_TOKEN is not set, returns GITHUB_AUTH_MISSING."""
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)

    class MockResp:
        def __init__(self):
            self.status_code = 401
            self.text = "Bad credentials"

        def json(self):
            return {"message": "Bad credentials"}

    monkeypatch.setattr("requests.get", lambda url, headers=None, timeout=None: MockResp())

    res = client.post("/api/repositories/validate", json={"repository": "private-org/private-repo", "branch": "main"})
    assert res.status_code == 401
    data = res.json()
    assert data["error"]["code"] == "GITHUB_AUTH_MISSING"


# ---------------------------------------------------------------------------
# 2. Runs Tests (create, duplicate returns 409, list)
# ---------------------------------------------------------------------------

def test_create_run_accepted(client, monkeypatch, db_session):
    """Creating a run persists the row and returns 202 with run_id, status, created_at."""
    monkeypatch.setattr("backend.main.run_agent_workflow_background", lambda state: None)

    repo_name = f"test-owner/repo-{uuid.uuid4().hex[:6]}"
    payload = {
        "repository": repo_name,
        "branch": "main",
        "pipeline": "functional",
        "logs": "FAILED test_something.py: AssertionError: 1 != 2"
    }
    headers = {"Idempotency-Key": f"key-{uuid.uuid4().hex[:6]}"}

    res = client.post("/api/runs", json=payload, headers=headers)
    assert res.status_code == 202
    data = res.json()
    assert "run_id" in data
    assert data["status"] == "pending"
    assert "created_at" in data

    # Verify run row is persisted in database
    inc = db_session.query(Incident).filter(Incident.id == data["run_id"]).first()
    assert inc is not None
    assert inc.repo == repo_name
    assert inc.branch == "main"
    assert inc.final_outcome == "pending"


def test_create_run_duplicate_returns_409(client, monkeypatch):
    """Submitting while an active run exists for same repo/branch returns 409 CONFLICT."""
    monkeypatch.setattr("backend.main.run_agent_workflow_background", lambda state: None)

    repo_name = f"test-owner/dup-{uuid.uuid4().hex[:6]}"
    payload = {
        "repository": repo_name,
        "branch": "main",
        "pipeline": "functional",
        "logs": "FAILED tests"
    }

    res1 = client.post("/api/runs", json=payload)
    assert res1.status_code == 202

    res2 = client.post("/api/runs", json=payload)
    assert res2.status_code == 409
    data2 = res2.json()
    assert data2["error"]["code"] == "CONFLICT"


def test_create_run_missing_ci_evidence_422(client, monkeypatch):
    """When a branch has no CI failure and no logs are supplied, returns 422 with reason."""
    monkeypatch.setenv("AEGIS_REQUIRE_CI_EVIDENCE", "true")
    repo_name = f"fresh-owner/clean-repo-{uuid.uuid4().hex[:6]}"
    payload = {
        "repository": repo_name,
        "branch": "main",
        "pipeline": "functional"
    }

    res = client.post("/api/runs", json=payload)
    assert res.status_code == 422
    data = res.json()
    assert "error" in data
    assert data["error"]["code"] == "MISSING_CI_FAILURE"


def test_list_runs(client):
    """GET /api/runs returns items array and total count."""
    res = client.get("/api/runs?limit=10")
    assert res.status_code == 200
    data = res.json()
    assert "total" in data
    assert "items" in data
    assert isinstance(data["items"], list)
    if data["items"]:
        item = data["items"][0]
        assert "run_id" in item
        assert "repository" in item
        assert "branch" in item
        assert "run_type" in item
        assert "status" in item
        assert "created_at" in item


# ---------------------------------------------------------------------------
# 3. Monitors Tests (enabling creates hook, repeated creates none, disabling)
# ---------------------------------------------------------------------------

def test_monitor_enabling_creates_one_hook(client, monkeypatch, db_session):
    """Enabling monitor registers webhook via GitHub API and persists active state."""
    monkeypatch.setenv("GITHUB_TOKEN", "fake-test-token")
    monkeypatch.setenv("PUBLIC_WEBHOOK_URL", "https://aegis.ci/webhook")

    created_hooks = []

    class MockResp:
        def __init__(self, status_code, data):
            self.status_code = status_code
            self._data = data
            self.text = json.dumps(data)

        def json(self):
            return self._data

    def mock_get(url, headers=None, timeout=None):
        return MockResp(200, [])  # No existing hooks

    def mock_post(url, json=None, headers=None, timeout=None):
        new_hook = {"id": 12345, "config": {"url": json.get("config", {}).get("url")}}
        created_hooks.append(new_hook)
        return MockResp(201, new_hook)

    monkeypatch.setattr("requests.get", mock_get)
    monkeypatch.setattr("requests.post", mock_post)

    repo_name = f"test-owner/mon-{uuid.uuid4().hex[:6]}"
    payload = {"repository": repo_name, "branch": "main", "enabled": True}

    res = client.put("/api/monitors", json=payload)
    assert res.status_code == 200
    data = res.json()
    assert data["enabled"] is True
    assert data["status"] == "active"
    assert data["hook_id"] == "12345"
    assert len(created_hooks) == 1


def test_monitor_repeated_enable_creates_none(client, monkeypatch):
    """Repeatedly enabling monitor reuses matching hook and creates no duplicates."""
    monkeypatch.setenv("GITHUB_TOKEN", "fake-test-token")
    monkeypatch.setenv("PUBLIC_WEBHOOK_URL", "https://aegis.ci/webhook")

    call_count = {"create": 0}

    class MockResp:
        def __init__(self, status_code, data):
            self.status_code = status_code
            self._data = data
            self.text = json.dumps(data)

        def json(self):
            return self._data

    def mock_get(url, headers=None, timeout=None):
        return MockResp(200, [{"id": 12345, "config": {"url": "https://aegis.ci/webhook"}}])

    def mock_post(url, json=None, headers=None, timeout=None):
        call_count["create"] += 1
        return MockResp(201, {"id": 99999})

    monkeypatch.setattr("requests.get", mock_get)
    monkeypatch.setattr("requests.post", mock_post)

    repo_name = f"test-owner/repeat-{uuid.uuid4().hex[:6]}"
    payload = {"repository": repo_name, "branch": "main", "enabled": True}

    res1 = client.put("/api/monitors", json=payload)
    assert res1.status_code == 200

    res2 = client.put("/api/monitors", json=payload)
    assert res2.status_code == 200
    assert call_count["create"] == 0  # Reused hook, none created!


def test_monitor_disabling_keeps_hook_while_another_branch_uses_it(client, monkeypatch, db_session):
    """Disabling one branch does not delete hook if another branch in repo is enabled."""
    monkeypatch.setenv("GITHUB_TOKEN", "fake-test-token")
    deleted_hooks = []

    class MockResp:
        def __init__(self, status_code):
            self.status_code = status_code
            self.text = ""

    def mock_delete(url, headers=None, timeout=None):
        deleted_hooks.append(url)
        return MockResp(204)

    monkeypatch.setattr("requests.delete", mock_delete)

    repo_name = f"test-owner/multi-branch-{uuid.uuid4().hex[:6]}"

    # Add branch main (enabled) and branch dev (enabled)
    m1 = RepoMonitor(repo=repo_name, branch="main", enabled=True, status="active", webhook_id="hook-abc")
    m2 = RepoMonitor(repo=repo_name, branch="dev", enabled=True, status="active", webhook_id="hook-abc")
    db_session.add(m1)
    db_session.add(m2)
    db_session.commit()

    # Disable main
    res = client.put("/api/monitors", json={"repository": repo_name, "branch": "main", "enabled": False})
    assert res.status_code == 200
    assert res.json()["enabled"] is False

    # Hook was NOT deleted because 'dev' is still enabled!
    assert len(deleted_hooks) == 0

    # Now disable dev as well -> this was the last enabled branch, so hook is deleted
    res_dev = client.put("/api/monitors", json={"repository": repo_name, "branch": "dev", "enabled": False})
    assert res_dev.status_code == 200
    assert len(deleted_hooks) == 1



def test_monitor_github_errors_are_stored(client, monkeypatch):
    """When GitHub webhook registration fails, error is stored in last_error."""
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")

    class MockResp:
        def __init__(self):
            self.status_code = 403
            self.text = "Must have admin rights to Repository"

    monkeypatch.setattr("requests.get", lambda url, headers=None, timeout=None: MockResp())
    monkeypatch.setattr("requests.post", lambda url, json=None, headers=None, timeout=None: MockResp())

    repo_name = f"test-owner/err-{uuid.uuid4().hex[:6]}"
    res = client.put("/api/monitors", json={"repository": repo_name, "branch": "main", "enabled": True})
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "failed"
    assert data["last_error"] is not None
    assert "admin rights" in data["last_error"]


# ---------------------------------------------------------------------------
# 4. Webhook Signature Tests (valid accepted, invalid rejected)
# ---------------------------------------------------------------------------

def test_webhook_signature_verification(client, monkeypatch, db_session):
    """X-Hub-Signature-256 with HMAC-SHA256 accepts valid and rejects invalid."""
    monkeypatch.setattr("backend.main.run_agent_workflow_background", lambda state: None)
    secret = "my-test-webhook-secret"
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", secret)

    repo_name = f"test-owner/hook-{uuid.uuid4().hex[:6]}"
    # Register enabled monitor for main
    mon = RepoMonitor(repo=repo_name, branch="main", enabled=True, status="active")
    db_session.add(mon)
    db_session.commit()

    payload_dict = {
        "ref": "refs/heads/main",
        "repository": {"full_name": repo_name},
        "after": "c0ffee123"
    }
    payload_bytes = json.dumps(payload_dict).encode("utf-8")

    # Valid signature
    valid_sig = "sha256=" + hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    headers_valid = {
        "X-Hub-Signature-256": valid_sig,
        "X-GitHub-Event": "push",
        "Content-Type": "application/json"
    }
    res_valid = client.post("/api/webhook/github", content=payload_bytes, headers=headers_valid)
    assert res_valid.status_code == 200
    assert res_valid.json()["status"] == "dispatched"

    # Invalid signature
    headers_invalid = {
        "X-Hub-Signature-256": "sha256=badsignature0000000000000000000000000000000000000000000000000000",
        "X-GitHub-Event": "push",
        "Content-Type": "application/json"
    }
    res_invalid = client.post("/api/webhook/github", content=payload_bytes, headers=headers_invalid)
    assert res_invalid.status_code == 401
    assert "Invalid X-Hub-Signature-256" in res_invalid.text
