import concurrent.futures
import os
import shutil
import sqlite3
import tempfile
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from backend.database import SessionLocal, init_db
from backend.main import app
from backend.models import ExecutionEvent, HumanResolution, Incident
from backend.services.event_recorder import record_execution_event

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_escalation_test_data():
    init_db()
    prefixes = ("esc-test-", "esc-page-", "esc-comp-", "esc-sec-", "esc-func-")
    db = SessionLocal()
    try:
        ids = [r[0] for r in db.query(Incident.id).all() if r[0].startswith(prefixes)]
        if ids:
            db.query(HumanResolution).filter(HumanResolution.run_id.in_(ids)).delete(synchronize_session=False)
            db.query(ExecutionEvent).filter(ExecutionEvent.run_id.in_(ids)).delete(synchronize_session=False)
            db.query(Incident).filter(Incident.id.in_(ids)).delete(synchronize_session=False)
            db.commit()
    finally:
        db.close()

    yield

    db = SessionLocal()
    try:
        ids = [r[0] for r in db.query(Incident.id).all() if r[0].startswith(prefixes)]
        if ids:
            db.query(HumanResolution).filter(HumanResolution.run_id.in_(ids)).delete(synchronize_session=False)
            db.query(ExecutionEvent).filter(ExecutionEvent.run_id.in_(ids)).delete(synchronize_session=False)
            db.query(Incident).filter(Incident.id.in_(ids)).delete(synchronize_session=False)
            db.commit()
    finally:
        db.close()


def _create_incident(
    run_id: str,
    repo: str = "octocat/Hello-World",
    pipeline: str = "functional",
    final_outcome: str = "escalated",
    finished_at: datetime = None,
    attempts_made: int = 3,
    max_attempts: int = 3,
    diagnosis_category: str = None,
    notes: str = None,
):
    db = SessionLocal()
    try:
        inc = Incident(
            id=run_id,
            repo=repo,
            commit_sha="deadbeef1234",
            branch="main",
            pipeline=pipeline,
            final_outcome=final_outcome,
            started_at=datetime(2026, 11, 20, 10, 0, 0),
            finished_at=finished_at or datetime(2026, 11, 20, 10, 5, 0),
            attempts_made=attempts_made,
            max_attempts=max_attempts,
            diagnosis_category=diagnosis_category,
            notes=notes,
        )
        db.add(inc)
        db.commit()
    finally:
        db.close()


def test_list_filters_sorting_and_250_cursor_pagination():
    """Verify status/pipeline filters, tie-breaking sort, and cursor paging across 250 escalations."""
    base_time = datetime(2026, 11, 1, 12, 0, 0)
    db = SessionLocal()
    try:
        # 250 escalations, 50 sharing identical timestamp to test tie-breaking
        for i in range(250):
            rid = f"esc-page-{i:04d}"
            pipe = "security" if i % 2 == 0 else "functional"
            outcome = "security_escalated" if pipe == "security" else "escalated"
            ts = base_time if i < 50 else base_time + timedelta(seconds=i)
            inc = Incident(
                id=rid,
                repo="octocat/Hello-World",
                commit_sha=f"sha{i:04d}",
                branch="main",
                pipeline=pipe,
                final_outcome=outcome,
                finished_at=ts,
                timestamp=ts,
                attempts_made=3,
                max_attempts=3,
            )
            db.add(inc)
            if i % 5 == 0:
                db.add(
                    HumanResolution(
                        run_id=rid,
                        note=f"Resolved {rid}",
                        idempotency_key=str(uuid.uuid4()),
                    )
                )
        db.commit()
    finally:
        db.close()

    # Page through all 250 using limit=60, sort=oldest
    seen_ids = []
    cursor = None
    pages = 0
    while True:
        url = "/api/escalations?status=all&pipeline=all&sort=oldest&limit=60"
        if cursor:
            url += f"&cursor={cursor}"
        resp = client.get(url)
        assert resp.status_code == 200
        data = resp.json()
        assert data["counts"]["all"] >= 250
        page_ids = [item["incident_id"] for item in data["items"] if item["incident_id"].startswith("esc-page-")]
        seen_ids.extend(page_ids)
        pages += 1
        if not data["has_more"]:
            break
        cursor = data["next_cursor"]
        assert cursor is not None

    assert pages >= 5
    assert len(seen_ids) == 250
    assert len(set(seen_ids)) == 250  # Zero duplicates, zero gaps

    # Verify tie-break order on identical timestamps for oldest: ascending incident_id
    first_50 = [x for x in seen_ids if int(x.split("-")[-1]) < 50][:50]
    assert first_50 == sorted(first_50)

    # Verify pipeline + status filters
    resp_sec_res = client.get("/api/escalations?status=resolved&pipeline=security&limit=100")
    assert resp_sec_res.status_code == 200
    d = resp_sec_res.json()
    assert all(it["pipeline"] == "security" and it["resolution_status"] == "resolved" for it in d["items"])

    # Invalid cursor returns 422
    assert client.get("/api/escalations?cursor=not_valid_base64!!!").status_code == 422


def test_escalated_at_event_vs_run_end_source():
    """escalated_at uses event timestamp when present, and run_end when not."""
    run_end_ts = datetime(2026, 11, 21, 9, 30, 0)
    _create_incident("esc-test-no-ev", finished_at=run_end_ts)
    _create_incident("esc-test-with-ev", finished_at=run_end_ts)
    record_execution_event(
        run_id="esc-test-with-ev",
        event_type="escalated",
        stage="resolution",
        agent="reviewer",
        attempt=3,
        status="escalated",
        title="Escalated",
        summary="Max attempts reached",
        details={"reason": "Tests failed 3 times"},
    )

    r1 = client.get("/api/escalations/esc-test-no-ev").json()
    assert r1["escalated_at_source"] == "run_end"
    assert r1["escalated_at"].startswith("2026-11-21T09:30:00")
    assert r1["escalation_reason"] is None

    r2 = client.get("/api/escalations/esc-test-with-ev").json()
    assert r2["escalated_at_source"] == "event"
    assert r2["escalation_reason"] == "Tests failed 3 times"


def test_detail_error_codes_and_null_unrecorded_fields():
    """422 malformed ID, 404 unknown or completed run, null for unrecorded controller fields."""
    assert client.get("/api/escalations/bad!id").status_code == 422
    assert client.get("/api/escalations/esc-test-missing").status_code == 404

    _create_incident("esc-comp-001", final_outcome="completed")
    assert client.get("/api/escalations/esc-comp-001").status_code == 404

    _create_incident("esc-test-nulls", final_outcome="escalated", diagnosis_category=None)
    record_execution_event(
        run_id="esc-test-nulls",
        event_type="escalated",
        stage="resolution",
        agent="reviewer",
        attempt=1,
        status="escalated",
        title="Escalated",
        summary="Stopped",
        details={},  # No structured controller fields recorded
    )
    resp = client.get("/api/escalations/esc-test-nulls")
    assert resp.status_code == 200
    data = resp.json()
    assert data["category"] is None
    assert data["severity"] is None
    assert data["controller_decision"] is None
    assert data["termination_condition"] is None
    assert data["last_failed_validation"] is None
    assert data["rejection_rationale"] is None
    assert data["final_attempt_outcome"] is None


def test_attempts_order_status_and_judge_approval_unvalidated():
    """Attempts follow controller order; judge approval alone never produces VALIDATED."""
    _create_incident("esc-sec-001", pipeline="security", final_outcome="security_escalated")

    # Round 1: rejected + retry
    record_execution_event(
        run_id="esc-sec-001",
        event_type="defender_proposal",
        stage="defense",
        agent="defender_a",
        round_num=1,
        status="proposed",
        title="Defender A proposed",
        summary="Proposal 1",
        discriminator="a1",
    )
    record_execution_event(
        run_id="esc-sec-001",
        event_type="judge_decision",
        stage="judge",
        agent="judge",
        round_num=1,
        status="rejected",
        title="Judge rejected",
        summary="Semgrep still failed",
        details={"validated": False, "judge_feedback": "Fix SQLi"},
    )
    record_execution_event(
        run_id="esc-sec-001",
        event_type="next_round_started",
        stage="defense",
        agent="judge",
        round_num=2,
        status="retry",
        title="Round 2 started",
        summary="Retrying with feedback",
    )
    # Round 2: LLM Judge says approved, but deterministic validated=False and tests_failed=1 -> MUST NOT be VALIDATED
    record_execution_event(
        run_id="esc-sec-001",
        event_type="sandbox_tests",
        stage="judge",
        agent="judge",
        round_num=2,
        status="failed",
        title="Tests failed",
        summary="1 test failed",
        details={"tests_run": 5, "tests_passed": 4, "tests_failed": 1, "validated": False},
    )
    record_execution_event(
        run_id="esc-sec-001",
        event_type="judge_decision",
        stage="judge",
        agent="judge",
        round_num=2,
        status="approved",
        title="Judge approved",
        summary="Judge liked patch but deterministic gate failed",
        details={"validated": False, "judge_decision": {"decision": "APPROVED", "rationale": "Looks good"}},
    )
    # Round 3: Incomplete
    record_execution_event(
        run_id="esc-sec-001",
        event_type="defender_proposal",
        stage="defense",
        agent="defender_b",
        round_num=3,
        status="proposed",
        title="Defender B proposed",
        summary="Incomplete round",
        discriminator="b3",
    )

    resp = client.get("/api/escalations/esc-sec-001/attempts")
    assert resp.status_code == 200
    body = resp.json()
    atts = body["attempts"]
    assert [a["number"] for a in atts] == [1, 2, 3]
    assert atts[0]["status"] == "REJECTED"
    assert atts[1]["status"] == "FAILED"
    assert atts[1]["status"] != "VALIDATED"
    assert atts[1]["validated"] is False
    assert atts[2]["status"] == "INCOMPLETE"


def test_resolution_idempotency_conflict_concurrency_and_immutability():
    """201 first, 200 idempotent replay, 422 diff body, 409 conflict, parallel safety, and no table mutation."""
    _create_incident("esc-func-001", repo="octocat/Hello-World", final_outcome="escalated")
    record_execution_event(
        run_id="esc-func-001",
        event_type="escalated",
        stage="resolution",
        agent="reviewer",
        attempt=3,
        status="escalated",
        title="Escalated",
        summary="Stopped after 3 attempts",
    )

    # Snapshot runs & events before resolution
    db = SessionLocal()
    try:
        inc_before = db.query(Incident).filter(Incident.id == "esc-func-001").first()
        snap_inc_before = (inc_before.final_outcome, inc_before.patch_diff, inc_before.notes, inc_before.attempts_made)
        events_before = [(e.id, e.seq, e.event_type, e.summary) for e in db.query(ExecutionEvent).filter(ExecutionEvent.run_id == "esc-func-001").order_by(ExecutionEvent.seq).all()]
    finally:
        db.close()

    key1 = str(uuid.uuid4())
    payload1 = {
        "note": "Fixed manually in hotfix branch.",
        "reference_url": "https://github.com/octocat/Hello-World/pull/99#issuecomment-1",
    }

    # 1. First POST -> 201, fragment stripped
    r1 = client.post("/api/escalations/esc-func-001/resolution", json=payload1, headers={"Idempotency-Key": key1})
    assert r1.status_code == 201
    assert r1.json()["reference_url"] == "https://github.com/octocat/Hello-World/pull/99"

    # 2. Replay same key & body -> 200
    r2 = client.post("/api/escalations/esc-func-001/resolution", json=payload1, headers={"Idempotency-Key": key1})
    assert r2.status_code == 200
    assert r2.json()["note"] == payload1["note"]

    # 3. Same key with different body -> 422
    r3 = client.post(
        "/api/escalations/esc-func-001/resolution",
        json={"note": "Different note", "reference_url": None},
        headers={"Idempotency-Key": key1},
    )
    assert r3.status_code == 422

    # 4. Different key -> 409 with stored resolution
    r4 = client.post(
        "/api/escalations/esc-func-001/resolution",
        json={"note": "Second engineer note", "reference_url": None},
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert r4.status_code == 409
    assert r4.json()["resolution"]["note"] == payload1["note"]

    # 5. Persistence survives new session & snapshots unchanged
    db = SessionLocal()
    try:
        saved = db.query(HumanResolution).filter(HumanResolution.run_id == "esc-func-001").first()
        assert saved is not None
        assert saved.note == payload1["note"]
        inc_after = db.query(Incident).filter(Incident.id == "esc-func-001").first()
        assert (inc_after.final_outcome, inc_after.patch_diff, inc_after.notes, inc_after.attempts_made) == snap_inc_before
        events_after = [(e.id, e.seq, e.event_type, e.summary) for e in db.query(ExecutionEvent).filter(ExecutionEvent.run_id == "esc-func-001").order_by(ExecutionEvent.seq).all()]
        assert events_after == events_before
    finally:
        db.close()

    # 6. Parallel POSTs in separate sessions -> one 201 and one 409
    _create_incident("esc-func-002", repo="octocat/Hello-World", final_outcome="escalated")

    def _submit(idx: int):
        c = TestClient(app)
        return c.post(
            "/api/escalations/esc-func-002/resolution",
            json={"note": f"Concurrent resolve {idx}"},
            headers={"Idempotency-Key": str(uuid.uuid4())},
        ).status_code

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        codes = list(pool.map(_submit, [1, 2]))
    assert sorted(codes) == [201, 409]


def test_resolution_note_and_reference_validation():
    """Verify note length/NUL/secret checks and reference URL scheme/host/repo/path checks."""
    _create_incident("esc-test-val", repo="octocat/Hello-World", final_outcome="escalated")

    bad_notes = [
        "",
        "   \n\t  ",
        "a" * 2001,
        "hello\x00world",
        "token is ghp_1234567890abcdef1234567890abcdef123456",
    ]
    for bad in bad_notes:
        r = client.post(
            "/api/escalations/esc-test-val/resolution",
            json={"note": bad},
            headers={"Idempotency-Key": str(uuid.uuid4())},
        )
        assert r.status_code == 422

    # Ensure nothing was stored and planted secret does not appear
    db = SessionLocal()
    try:
        assert db.query(HumanResolution).filter(HumanResolution.run_id == "esc-test-val").count() == 0
    finally:
        db.close()

    bad_urls = [
        "http://github.com/octocat/Hello-World/pull/1",
        "https://user:pass@github.com/octocat/Hello-World/pull/1",
        "https://evil.com/octocat/Hello-World/pull/1",
        "https://github.com/other/repo/pull/1",
        "https://github.com/octocat/Hello-World/blob/main/README.md",
        "javascript:alert(1)",
    ]
    for bad_url in bad_urls:
        r = client.post(
            "/api/escalations/esc-test-val/resolution",
            json={"note": "Valid note", "reference_url": bad_url},
            headers={"Idempotency-Key": str(uuid.uuid4())},
        )
        assert r.status_code == 422


def test_migration_preserves_existing_rows():
    """Migration on a copy of existing DB preserves all rows."""
    tmp_dir = tempfile.mkdtemp()
    try:
        db_copy = os.path.join(tmp_dir, "copy.db")
        if os.path.exists("aegis.db"):
            shutil.copyfile("aegis.db", db_copy)
        else:
            conn = sqlite3.connect(db_copy)
            conn.execute("CREATE TABLE incidents (id TEXT PRIMARY KEY, repo TEXT, commit_sha TEXT)")
            conn.execute("INSERT INTO incidents VALUES ('legacy-1', 'a/b', '123')")
            conn.commit()
            conn.close()

        conn_before = sqlite3.connect(db_copy)
        count_before = conn_before.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
        conn_before.close()

        from sqlalchemy import create_engine
        from backend.database import Base
        eng = create_engine(f"sqlite:///{db_copy}")
        Base.metadata.create_all(bind=eng)

        conn_after = sqlite3.connect(db_copy)
        count_after = conn_after.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
        tables = {r[0] for r in conn_after.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        conn_after.close()

        assert count_after == count_before
        assert "human_resolutions" in tables
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

