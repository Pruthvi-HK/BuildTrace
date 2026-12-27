from concurrent.futures import ThreadPoolExecutor
from queue import Queue
from uuid import uuid4

import pytest
from sqlalchemy import event, text
from sqlmodel import Session
from test_stage5b_collaboration import _client, _tasks, _user
from test_stage6_project_tenant import _organization_member, _wait_for_blocker

from backend.app.models import Membership, OrganizationRole, OrganizationType, Project, ProjectRole
from backend.app.organization_services import change_member
from backend.app.security import AuthenticatedPrincipal
from backend.app.services import add_project_member, change_member_role, remove_project_member


@pytest.mark.parametrize("change", ["remove", "demote", "offboard", "personal-remove"])
def test_dashboard_waits_for_committed_authorization_change(session, monkeypatch, change):
    owner, project, _, _ = _tasks(
        session, OrganizationType.CORPORATE if change == "offboard" else None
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

    path = {"offboard": org_url, "personal-remove": personal_url}.get(change, project_url)
    with engine.connect() as conn, ThreadPoolExecutor(max_workers=1) as pool:
        transaction = conn.begin()
        blocker = conn.execute(text("SELECT pg_backend_pid()")).scalar_one()
        with Session(bind=conn, join_transaction_mode="create_savepoint") as writer:
            if change == "offboard":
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
        if change == "personal-remove":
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
    session.add_all(cohort[:-1])
    session.flush()
    memberships = [
        Membership(
            project_id=row.id,
            user_id=oid,
            role=ProjectRole.LEADER,
            user_membership_epoch=owner.membership_epoch,
        )
        for row in cohort
    ]
    session.add_all(memberships[:-1])
    session.commit()
    client = _client(session, monkeypatch, owner)
    engine = session.get_bind()
    plans = []
    statements = []

    def explain(conn, cursor, statement, params, context, many):
        if not statement.startswith("SELECT"):
            return
        statements.append(statement)
        if "count(" not in statement and "LIMIT" not in statement:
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
