"""Bounded planner and query-count evidence for the notification inbox."""

from sqlalchemy import event
from test_stage5b_collaboration import _client, _tasks, _user

from backend.app.models import ProjectRole
from backend.app.notification_worker import process_notification_batch
from backend.app.schemas import TaskCreate
from backend.app.services import add_project_member, create_task


def test_notification_query_shape(session, monkeypatch):
    owner, project, _, _ = _tasks(session)
    worker = _user(session)
    oid, pid, wid = owner.id, project.id, worker.id
    add_project_member(session, oid, pid, wid, ProjectRole.STUDENT)
    for number in range(12):
        create_task(
            session,
            oid,
            pid,
            TaskCreate(title=f"Planner task {number}", assignee_user_id=wid),
        )
    engine = session.get_bind()
    client = _client(session, monkeypatch, worker)
    selects = []
    plans = []

    def record(connection, cursor, statement, parameters, context, many):
        if not statement.startswith("SELECT"):
            return
        selects.append(statement)
        if "FOR UPDATE" in statement or not any(
            name in statement for name in ("recipient_notifications", "notification_jobs")
        ):
            return
        with connection.connection.driver_connection.cursor() as probe:
            probe.execute("EXPLAIN (FORMAT JSON) " + statement, parameters)
            plan = probe.fetchone()[0][0]["Plan"]
        plans.append(plan["Node Type"])

    event.listen(engine, "before_cursor_execute", record)
    try:
        assert process_notification_batch(engine, limit=5) == {"projected": 5}
        print("Five-job batch SELECTs", len(selects), "plan roots", plans)
        selects.clear()
        plans.clear()
        response = client.get("/api/v1/notifications", params={"state": "unread", "limit": 2})
        assert response.status_code == 200
        assert len(response.json()["items"]) == 2 and response.json()["more"]
        assert sum("recipient_notifications" in sql for sql in selects) == 1
        assert "Limit" in plans
        print("List SELECTs", len(selects), "plan roots", plans)
        selects.clear()
        plans.clear()
        assert client.get("/api/v1/notifications/unread-count").json() == {"unread": 5}
        assert sum("recipient_notifications" in sql for sql in selects) == 1
        assert "Aggregate" in plans
        print("Count SELECTs", len(selects), "plan roots", plans)
    finally:
        event.remove(engine, "before_cursor_execute", record)
