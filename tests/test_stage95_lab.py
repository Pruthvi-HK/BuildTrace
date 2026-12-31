import pytest

from tests import stage95_lab


def test_catalog_comparison_normalizes_only_literal_array_casts():
    source = (
        "state = ANY ((ARRAY['pending'::character varying, 'running'::character varying])::text[])"
    )
    restored = (
        "state = ANY (ARRAY[('pending'::character varying)::text, "
        "('running'::character varying)::text])"
    )
    assert stage95_lab.normalize_catalog_definition(source) == restored
    changed = source.replace("'running'", "'completed'")
    assert stage95_lab.normalize_catalog_definition(changed) != restored
    altered_type = source.replace("::text[]", "::varchar[]")
    assert stage95_lab.normalize_catalog_definition(altered_type) == altered_type


@pytest.mark.parametrize("address", ["127.0.0.1:5433", "0.0.0.0:49152", "tcp://remote:49152"])
def test_lab_rejects_unapproved_database_endpoint(monkeypatch, address):
    monkeypatch.setattr(stage95_lab, "run", lambda *_args: address)
    with pytest.raises(RuntimeError, match="lab port"):
        stage95_lab.engine_for("synthetic-id", "synthetic-password", stage95_lab.SOURCE)


def test_lab_refuses_cleanup_without_exact_container_label(monkeypatch):
    calls = []

    def fake_run(*command):
        calls.append(command)
        return "other-run"

    monkeypatch.setattr(stage95_lab, "run", fake_run)
    with pytest.raises(RuntimeError, match="outside the synthetic lab"):
        stage95_lab.remove_database("synthetic-id", "expected-run")
    assert [call[1] for call in calls] == ["inspect"]
