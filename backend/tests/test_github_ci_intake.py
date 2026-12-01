import io
import os
import zipfile
from unittest.mock import patch

import pytest
import requests
from fastapi.testclient import TestClient

from backend.main import app
from backend.services.github_ci_intake import CIIntakeError, fetch_github_actions_failure


class _MockResponse:
    def __init__(self, status_code: int, json_data=None, content: bytes = b"", headers=None):
        self.status_code = status_code
        self._json_data = json_data
        self.content = content
        self.headers = headers or {}

    def json(self):
        return self._json_data


def _make_logs_zip(entries: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, text in entries.items():
            zf.writestr(name, text)
    return buf.getvalue()


def test_fetch_github_actions_failure_extracts_failed_job_logs_and_scrubs_secrets():
    zip_bytes = _make_logs_zip({
        "build/1_setup.txt": "Setup complete\n",
        "test/2_pytest.txt": (
            "FAILED tests/test_math.py::test_add - assert 3 == 4\n"
            "token=ghp_1234567890abcdef1234567890abcdef1234\n"
        ),
    })

    def fake_get(url, params=None, headers=None, timeout=None, allow_redirects=False):
        if url.endswith("/actions/runs"):
            return _MockResponse(200, {
                "workflow_runs": [
                    {
                        "id": 999111,
                        "name": "CI",
                        "head_branch": "main",
                        "head_sha": "abc123def456",
                        "status": "completed",
                        "conclusion": "failure",
                        "repository": {"full_name": "vishwaa55/Testapp1"},
                    }
                ]
            })
        if url.endswith("/actions/runs/999111/jobs"):
            return _MockResponse(200, {
                "jobs": [
                    {
                        "name": "test",
                        "conclusion": "failure",
                        "steps": [{"name": "Run pytest", "conclusion": "failure"}],
                    }
                ]
            })
        if url.endswith("/actions/runs/999111/logs"):
            return _MockResponse(200, content=zip_bytes)
        raise AssertionError(f"Unexpected URL: {url}")

    with patch("backend.services.github_ci_intake.requests.get", side_effect=fake_get):
        result = fetch_github_actions_failure("vishwaa55/Testapp1", "main", token="ghp_test_token")

    assert result["gh_run_id"] == 999111
    assert result["commit_sha"] == "abc123def456"
    assert result["workflow_name"] == "CI"
    assert result["failed_jobs"] == ["test"]
    assert "FAILED tests/test_math.py::test_add" in result["logs"]
    assert "ghp_1234567890abcdef1234567890abcdef1234" not in result["logs"]


def test_fetch_github_actions_failure_filters_repo_and_branch_strictly():
    def fake_get(url, params=None, headers=None, timeout=None, allow_redirects=False):
        return _MockResponse(200, {
            "workflow_runs": [
                {
                    "id": 1001,
                    "name": "CI",
                    "head_branch": "feature/other",
                    "head_sha": "111",
                    "status": "completed",
                    "conclusion": "failure",
                    "repository": {"full_name": "vishwaa55/Testapp1"},
                },
                {
                    "id": 1002,
                    "name": "CI",
                    "head_branch": "main",
                    "head_sha": "222",
                    "status": "completed",
                    "conclusion": "failure",
                    "repository": {"full_name": "other-owner/other-repo"},
                },
            ]
        })

    with patch("backend.services.github_ci_intake.requests.get", side_effect=fake_get):
        with pytest.raises(CIIntakeError) as exc_info:
            fetch_github_actions_failure("vishwaa55/Testapp1", "main", token="ghp_test")

    assert exc_info.value.code == "MISSING_CI_FAILURE"


def test_fetch_github_actions_failure_missing_token_on_logs_403():
    def fake_get(url, params=None, headers=None, timeout=None, allow_redirects=False):
        if url.endswith("/actions/runs"):
            return _MockResponse(200, {
                "workflow_runs": [
                    {
                        "id": 45881784615,
                        "name": "CI",
                        "head_branch": "main",
                        "head_sha": "0b883f9",
                        "status": "completed",
                        "conclusion": "failure",
                        "repository": {"full_name": "vishwaa55/Testapp1"},
                    }
                ]
            })
        if url.endswith("/actions/runs/45881784615/jobs"):
            return _MockResponse(200, {
                "jobs": [
                    {
                        "name": "test",
                        "conclusion": "failure",
                        "steps": [{"name": "Set up Python", "conclusion": "failure"}],
                    }
                ]
            })
        if url.endswith("/actions/runs/45881784615/logs"):
            return _MockResponse(403, headers={"X-RateLimit-Remaining": "59"})
        raise AssertionError(f"Unexpected URL: {url}")

    with patch.dict(os.environ, {}, clear=False):
        os.environ.pop("GITHUB_TOKEN", None)
        with patch("backend.services.github_ci_intake.requests.get", side_effect=fake_get):
            with pytest.raises(CIIntakeError) as exc_info:
                fetch_github_actions_failure("vishwaa55/Testapp1", "main", token="")

    assert exc_info.value.status_code == 422
    assert exc_info.value.code == "GITHUB_AUTH_MISSING"
    assert "45881784615" in exc_info.value.message
    assert "GITHUB_TOKEN is missing" in exc_info.value.message


@pytest.mark.parametrize(
    "status_code,resp_headers,token,expected_code",
    [
        (401, {}, "bad_token", "GITHUB_AUTH_INVALID"),
        (403, {"X-RateLimit-Remaining": "50"}, "ghp_limited", "GITHUB_ACCESS_INSUFFICIENT"),
        (403, {"X-RateLimit-Remaining": "0"}, "ghp_valid", "GITHUB_RATE_LIMITED"),
        (410, {}, "ghp_valid", "CI_LOGS_UNAVAILABLE"),
    ],
)
def test_fetch_github_actions_failure_logs_http_errors(status_code, resp_headers, token, expected_code):
    def fake_get(url, params=None, headers=None, timeout=None, allow_redirects=False):
        if url.endswith("/actions/runs"):
            return _MockResponse(200, {
                "workflow_runs": [
                    {
                        "id": 777,
                        "name": "CI",
                        "head_branch": "main",
                        "head_sha": "deadbeef",
                        "status": "completed",
                        "conclusion": "failure",
                        "repository": {"full_name": "owner/repo"},
                    }
                ]
            })
        if url.endswith("/actions/runs/777/jobs"):
            return _MockResponse(200, {"jobs": []})
        if url.endswith("/actions/runs/777/logs"):
            return _MockResponse(status_code, headers=resp_headers)
        raise AssertionError(f"Unexpected URL: {url}")

    with patch("backend.services.github_ci_intake.requests.get", side_effect=fake_get):
        with pytest.raises(CIIntakeError) as exc_info:
            fetch_github_actions_failure("owner/repo", "main", token=token)

    assert exc_info.value.code == expected_code


def test_fetch_github_actions_failure_in_progress_and_success_and_network_error():
    with patch(
        "backend.services.github_ci_intake.requests.get",
        return_value=_MockResponse(200, {
            "workflow_runs": [
                {
                    "id": 501,
                    "name": "CI",
                    "head_branch": "main",
                    "status": "in_progress",
                    "conclusion": None,
                    "repository": {"full_name": "owner/repo"},
                }
            ]
        }),
    ):
        with pytest.raises(CIIntakeError) as exc_in_prog:
            fetch_github_actions_failure("owner/repo", "main", token="t")
        assert exc_in_prog.value.code == "CI_WORKFLOW_IN_PROGRESS"

    with patch(
        "backend.services.github_ci_intake.requests.get",
        return_value=_MockResponse(200, {
            "workflow_runs": [
                {
                    "id": 502,
                    "name": "CI",
                    "head_branch": "main",
                    "status": "completed",
                    "conclusion": "success",
                    "repository": {"full_name": "owner/repo"},
                }
            ]
        }),
    ):
        with pytest.raises(CIIntakeError) as exc_ok:
            fetch_github_actions_failure("owner/repo", "main", token="t")
        assert exc_ok.value.code == "NO_FAILING_CI_RUN"

    with patch(
        "backend.services.github_ci_intake.requests.get",
        side_effect=requests.Timeout("timed out"),
    ):
        with pytest.raises(CIIntakeError) as exc_net:
            fetch_github_actions_failure("owner/repo", "main", token="t")
        assert exc_net.value.code == "GITHUB_API_UNAVAILABLE"


def test_post_api_runs_uses_github_ci_intake_and_accepts_run(monkeypatch):
    import uuid
    from backend.database import SessionLocal
    from backend.models import Incident

    client = TestClient(app)
    unique_repo = f"intake-test-owner/intake-test-repo-{uuid.uuid4().hex[:8]}"

    monkeypatch.setenv("AEGIS_REQUIRE_CI_EVIDENCE", "true")
    monkeypatch.setattr(
        "backend.services.github_ci_intake.fetch_github_actions_failure",
        lambda repo, branch: {
            "gh_run_id": 888888,
            "commit_sha": "cafe1234",
            "workflow_name": "CI",
            "failed_jobs": ["test"],
            "logs": "FAILED tests/test_app.py::test_health",
        },
    )
    monkeypatch.setattr("backend.main.run_agent_workflow_background", lambda *args, **kwargs: None)

    resp = client.post(
        "/api/runs",
        json={
            "repository": f"https://github.com/{unique_repo}",
            "branch": "main",
            "pipeline_mode": "functional",
        },
    )
    assert resp.status_code == 202
    data = resp.json()
    assert data["run_id"].startswith("inc-")
    assert data["status"] == "pending"

    db = SessionLocal()
    try:
        row = db.query(Incident).filter(Incident.id == data["run_id"]).first()
        assert row is not None
        assert row.repo == unique_repo
        assert row.branch == "main"
        assert row.commit_sha == "cafe1234"
        assert "FAILED tests/test_app.py::test_health" in row.raw_logs
        db.query(Incident).filter(Incident.repo.like("intake-test-owner/%")).delete(synchronize_session=False)
        db.commit()
    finally:
        db.close()

