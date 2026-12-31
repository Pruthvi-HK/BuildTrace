from concurrent.futures import ThreadPoolExecutor
from queue import Queue
from statistics import median
from time import perf_counter
from uuid import uuid4

import pytest
from sqlalchemy import event, text
from sqlmodel import Session
from test_stage5a_account_lifecycle import _verified_user
from test_stage5b_collaboration import _client, _tasks, _user
from test_stage6_project_tenant import _organization_member, _wait_for_blocker

from backend.app.account_lifecycle import deactivate_account
from backend.app.models import Membership, OrganizationRole, OrganizationType, Project, ProjectRole
from backend.app.organization_services import change_member
from backend.app.security import AuthenticatedPrincipal
from backend.app.services import add_project_member, change_member_role, remove_project_member


@pytest.mark.parametrize(
    "change", ["remove", "demote", "offboard", "personal-remove", "personal-offboard"]
)
def test_dashboard_waits_for_committed_authorization_change(session, monkeypatch, change):
    owner, project, _, _ = _tasks(
        session, OrganizationType.CORPORATE if change.endswith("offboard") else None
    )
    viewer = _user(session)
    oid, pid, vid = owner.id, project.id, viewer.id
    org = project.organization_id
    principal = AuthenticatedPrincipal(oid, owner.auth_version)
    if org:
        _organization_member(session, org, viewer, OrganizationRole.MEMBER)
    add_project_member(session, oid, pid, vid, ProjectRole.FACULTY_MENTOR)
    client = _client(session, monkeypatch, viewer)
    project_url = f"/api/v1/projects/{pid}/dashboard"
    org_url = f"/api/v1/organizations/{org}/dashboard"
    personal_url = "/api/v1/dashboard/personal"
    assert client.get(project_url).json()["metrics"]["total"] == 2
    assert client.get(personal_url).json()["project_count"] == 1

    engine = session.get_bind()
    waiter = Queue()
    authority_table = "organizations" if org else "projects"

    def record_pid(conn, cursor, statement, params, context, many):
        if f"FROM {authority_table}" in statement and "FOR SHARE" in statement:
            waiter.put(conn.connection.driver_connection.info.backend_pid)

    path = {
        "offboard": org_url,
        "personal-remove": personal_url,
        "personal-offboard": personal_url,
    }.get(change, project_url)
    with engine.connect() as conn, ThreadPoolExecutor(max_workers=1) as pool:
        transaction = conn.begin()
        blocker = conn.execute(text("SELECT pg_backend_pid()")).scalar_one()
        with Session(bind=conn, join_transaction_mode="create_savepoint") as writer:
            if change.endswith("offboard"):
                change_member(writer, org, vid, principal, "offboard")
            elif change in {"remove", "personal-remove"}:
                remove_project_member(writer, oid, pid, vid)
            else:
                change_member_role(writer, oid, pid, vid, ProjectRole.STUDENT)
        event.listen(engine, "before_cursor_execute", record_pid)
        try:
            pending = pool.submit(client.get, path)
            _wait_for_blocker(engine, blocker, waiter.get(timeout=5))
            transaction.commit()
            result = pending.result(timeout=10)
        finally:
            event.remove(engine, "before_cursor_execute", record_pid)
            if transaction.is_active:
                transaction.rollback()
    if change == "demote":
        assert result.status_code == 200
        assert result.json()["role"] == "student"
        assert result.json()["metrics"]["total"] == 0
        assert result.json()["pending_count"] is None
    else:
        if change.startswith("personal-"):
            assert result.status_code == 200
            assert result.json()["project_count"] == result.json()["metrics"]["total"] == 0
            assert result.json()["attention"] == []
        else:
            assert result.status_code == 404
        assert client.get(project_url).status_code == 404
        personal = client.get(personal_url).json()
        assert personal["project_count"] == personal["metrics"]["total"] == 0
        assert personal["attention"] == []


def test_personal_candidate_limit_and_reporting_plans(session, monkeypatch):
    owner, project, _, _ = _tasks(session, OrganizationType.CORPORATE)
    oid, pid, org = owner.id, project.id, project.organization_id
    cohort = [
        Project(id=uuid4(), name=f"Plan fixture {index}", created_by_user_id=oid)
        for index in range(100)
    ]
    memberships = [
        Membership(
            project_id=row.id,
            user_id=oid,
            role=ProjectRole.LEADER,
            user_membership_epoch=owner.membership_epoch,
        )
        for row in cohort
    ]
    client = _client(session, monkeypatch, owner)
    engine = session.get_bind()
    plans = []
    statements = []

    personal_url = "/api/v1/dashboard/personal"
    previous = 0
    for candidates in (1, 10, 50, 100):
        end = candidates - 1
        session.add_all(cohort[previous:end])
        session.flush()
        session.add_all(memberships[previous:end])
        session.commit()
        previous = end
        expected = client.get(personal_url)
        assert expected.status_code == 200
        assert expected.json()["project_count"] == candidates

        transactions = []
        timings = []
        sql_counts = []

        def begin(conn):
            conn.info["dashboard_measurement_start"] = perf_counter()

        def end_transaction(conn, transactions=transactions):
            started = conn.info.pop("dashboard_measurement_start", None)
            if started is not None:
                transactions.append((perf_counter() - started) * 1000)

        def count(_conn, _cursor, statement, _params, _context, _many):
            if statement.startswith("SELECT"):
                statements.append(statement)

        listeners = (
            ("begin", begin),
            ("commit", end_transaction),
            ("rollback", end_transaction),
            ("before_cursor_execute", count),
        )
        for name, listener in listeners:
            event.listen(engine, name, listener)
        try:
            for _ in range(5):
                statements.clear()
                started = perf_counter()
                response = client.get(personal_url)
                timings.append((perf_counter() - started) * 1000)
                assert response.status_code == 200 and response.json() == expected.json()
                sql_counts.append(len(statements))
        finally:
            for name, listener in listeners:
                event.remove(engine, name, listener)
        assert max(sql_counts) <= 40
        print(
            f"personal candidates={candidates} SELECTs={sql_counts} "
            f"median request ms={median(timings):.1f} "
            f"median transaction ms={median(transactions):.1f}"
        )

    def explain(conn, cursor, statement, params, context, many):
        if not statement.startswith("SELECT"):
            return
        statements.append(statement)
        if all(token not in statement for token in ("count(", "LIMIT", "FOR SHARE")):
            return
        with conn.connection.driver_connection.cursor() as probe:
            probe.execute("EXPLAIN (FORMAT JSON) " + statement, params)
            root = probe.fetchone()[0][0]["Plan"]

        def nodes(plan):
            yield plan["Node Type"]
            for child in plan.get("Plans", []):
                yield from nodes(child)

        plans.append((statement, tuple(nodes(root))))

    event.listen(engine, "before_cursor_execute", explain)
    try:
        for scope, path in [
            ("personal", "/api/v1/dashboard/personal"),
            ("project", f"/api/v1/projects/{pid}/dashboard"),
            ("organization", f"/api/v1/organizations/{org}/dashboard"),
        ]:
            plans.clear()
            statements.clear()
            response = client.get(path)
            assert response.status_code == 200
            if scope == "personal":
                assert response.json()["project_count"] == 100
            assert any("Aggregate" in nodes for _, nodes in plans)
            if scope != "organization":
                assert any("Limit" in nodes and "task_relationships" in sql for sql, nodes in plans)
            print(scope, "selects", len(statements), "plans", [nodes for _, nodes in plans])
    finally:
        event.remove(engine, "before_cursor_execute", explain)
    session.add(cohort[-1])
    session.flush()
    session.add(memberships[-1])
    session.commit()
    for _ in range(2):
        response = client.get("/api/v1/dashboard/personal")
        assert response.status_code == 409
        assert response.json() == {"detail": "Personal reporting scope exceeds the project budget"}

    register_selects = []

    def count_register(_conn, _cursor, statement, _params, _context, _many):
        if statement.lstrip().startswith("SELECT"):
            register_selects.append(statement)

    event.listen(engine, "before_cursor_execute", count_register)
    try:
        register = client.get("/api/v1/projects")
    finally:
        event.remove(engine, "before_cursor_execute", count_register)
    assert register.status_code == 200
    items = register.json()
    assert {item["id"] for item in items} == {str(pid), *(str(row.id) for row in cohort)}
    assert all(item["current_membership_id"] for item in items)
    assert len(register_selects) <= 50


def test_personal_project_batch_locks_in_uuid_order(session, monkeypatch):
    owner, project, *_ = _tasks(session)
    other = Project(name="Other project", created_by_user_id=owner.id)
    session.add(other)
    session.flush()
    session.add(
        Membership(
            project_id=other.id,
            user_id=owner.id,
            role=ProjectRole.LEADER,
            user_membership_epoch=owner.membership_epoch,
        )
    )
    session.commit()
    first, second = sorted((project.id, other.id))
    client = _client(session, monkeypatch, owner)
    engine = session.get_bind()
    reader = Queue()

    def observe(conn, _cursor, statement, _params, _context, _many):
        if "FROM projects" in statement and "FOR SHARE" in statement:
            reader.put(conn.connection.driver_connection.info.backend_pid)

    with engine.connect() as blocker, ThreadPoolExecutor(max_workers=1) as pool:
        pid = blocker.execute(text("SELECT pg_backend_pid()")).scalar_one()
        blocker.execute(text("SELECT id FROM projects WHERE id = :id FOR UPDATE"), {"id": first})
        event.listen(engine, "before_cursor_execute", observe)
        try:
            pending = pool.submit(client.get, "/api/v1/dashboard/personal")
            _wait_for_blocker(engine, pid, reader.get(timeout=5))
            # If the reader had taken the larger UUID first, this would fail.
            with engine.begin() as probe:
                assert (
                    probe.execute(
                        text("SELECT id FROM projects WHERE id = :id FOR UPDATE NOWAIT"),
                        {"id": second},
                    ).scalar_one()
                    == second
                )
            blocker.rollback()
            response = pending.result(timeout=10)
            assert response.status_code == 200
            assert response.json()["project_count"] == 2
        finally:
            blocker.rollback()
            event.remove(engine, "before_cursor_execute", observe)


def test_personal_dashboard_waits_for_committed_account_deactivation(session, monkeypatch):
    owner, project, *_ = _tasks(session)
    viewer = _verified_user(session)
    principal = AuthenticatedPrincipal(viewer.id, viewer.auth_version)
    add_project_member(session, owner.id, project.id, viewer.id, ProjectRole.FACULTY_MENTOR)
    api = _client(session, monkeypatch, viewer)
    path = "/api/v1/dashboard/personal"
    assert api.get(path).json()["project_count"] == 1
    engine = session.get_bind()
    reader = Queue()

    def observe(conn, _cursor, statement, _params, _context, _many):
        if "FROM users" in statement and "FOR SHARE" in statement:
            reader.put(conn.connection.driver_connection.info.backend_pid)

    with engine.connect() as conn, ThreadPoolExecutor(max_workers=1) as pool:
        transaction = conn.begin()
        blocker = conn.execute(text("SELECT pg_backend_pid()")).scalar_one()
        with Session(bind=conn, join_transaction_mode="create_savepoint") as writer:
            deactivate_account(writer, principal, current_password="old-password-123")
        event.listen(engine, "before_cursor_execute", observe)
        try:
            pending = pool.submit(api.get, path)
            _wait_for_blocker(engine, blocker, reader.get(timeout=5))
            transaction.commit()
            assert pending.result(timeout=10).status_code == 401
        finally:
            event.remove(engine, "before_cursor_execute", observe)
            if transaction.is_active:
                transaction.rollback()
    assert api.get(path).status_code == 401
