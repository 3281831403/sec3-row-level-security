"""Public contract tests for row-level security."""

import pytest

from rls.policy import (
    apply,
    build_predicate,
    parse_policy,
    query_batch,
    resolve_identity,
)

SERVER_IDENTITY = {
    "user_id": "u-17",
    "tenant_id": "t1",
    "roles": ["analyst"],
}

REQUEST_IDENTITY = {
    "user_id": "u-99",
    "tenant_id": "t2",
    "roles": ["admin"],
}

TENANT_POLICY = {
    "id": "tenant-scope",
    "conditions": [
        {"field": "tenant_id", "op": "eq", "value": {"identity": "tenant_id"}}
    ],
}

ROLE_POLICY = {
    "id": "role-scope",
    "conditions": [{"field": "role", "op": "eq", "value": "analyst"}],
}


def test_public_parse_policy():
    parsed = parse_policy(
        {
            "conditions": [
                {
                    "field": "tenant_id",
                    "op": "eq",
                    "value": {"identity": "tenant_id"},
                }
            ]
        }
    )
    assert parsed == [
        {
            "field": "tenant_id",
            "op": "eq",
            "value": {"identity": "tenant_id"},
        }
    ]

    with pytest.raises(ValueError):
        parse_policy({"conditions": []})


def test_public_resolve_identity():
    context = {
        "server": {"identity": SERVER_IDENTITY},
        "request": {"identity": REQUEST_IDENTITY},
    }
    assert resolve_identity(context) == SERVER_IDENTITY


def test_public_predicate_stacks_policies():
    predicate = build_predicate([TENANT_POLICY, ROLE_POLICY], SERVER_IDENTITY)
    assert [condition["field"] for condition in predicate["conditions"]] == [
        "tenant_id",
        "role",
    ]


def test_public_apply_filters_rows():
    predicate = build_predicate([TENANT_POLICY], SERVER_IDENTITY)
    rows = [
        {"tenant_id": "t1", "id": 1},
        {"tenant_id": "t10", "id": 2},
    ]
    assert [row["id"] for row in apply(rows, predicate)] == [1]


def test_public_batch_requests_are_independent():
    queries = [
        {"id": "first", "rows": [{"tenant_id": "t1", "id": 1}]},
        {"id": "second", "rows": [{"tenant_id": "t1", "id": 2}]},
    ]
    outcome = query_batch(queries, TENANT_POLICY, SERVER_IDENTITY)
    assert [row["id"] for row in outcome["first"]] == [1]
    assert [row["id"] for row in outcome["second"]] == [2]