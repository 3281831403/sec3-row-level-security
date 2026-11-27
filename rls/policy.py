"""Row-level security policy helpers.

A policy is a mapping with a ``conditions`` list.  Each condition names a row
field, an operator, and either a literal or a server-identity reference::

    {"field": "tenant_id", "op": "eq",
     "value": {"identity": "tenant_id"}}

The helpers turn declarations into a predicate and use that predicate for the
normal, aggregate, and export read paths.  Every read path goes through the
same fail-closed filter: an empty or unresolvable policy never allows rows.
"""

from __future__ import annotations

_SUPPORTED_OPS = ("eq", "ne", "in", "exists")
_OP_TEXT = {"eq": "=", "ne": "!=", "in": "in", "exists": "exists"}


def _parse_clause(clause):
    """Parse one textual condition into a mapping."""
    parts = clause.strip().split()
    if len(parts) < 3:
        raise ValueError("condition text must contain field, operator and value")
    return {
        "field": parts[0],
        "op": parts[1],
        "value": " ".join(parts[2:]),
    }


def parse_policy(policy):
    """Return the normalized condition list for one policy."""
    if policy is None:
        raise ValueError("policy is required")

    if isinstance(policy, dict):
        raw_conditions = policy.get("conditions")
        if raw_conditions is None:
            raise ValueError("policy has no conditions key")
    elif isinstance(policy, (list, tuple)):
        raw_conditions = list(policy)
    else:
        raise TypeError("policy must be a mapping or a condition list")

    if not isinstance(raw_conditions, (list, tuple)):
        raise ValueError("conditions must be a list")

    parsed = []
    for item in raw_conditions:
        if isinstance(item, dict):
            parsed.append(dict(item))
        elif isinstance(item, str):
            parsed.append(_parse_clause(item))
        else:
            raise ValueError("condition must be a mapping or a string")

    if not parsed:
        # An empty condition set imposes no restriction at all, which is the
        # one thing a row-level policy must never do.
        raise ValueError(
            "empty policy rejected: conditions must contain at least one "
            "condition (an empty/unconditional policy would allow every row)"
        )

    return parsed


def resolve_identity(ctx):
    """Return the server-side identity used for policy evaluation.

    The request mapping is deliberately never read: callers cannot choose the
    identity their queries are scoped to.
    """
    if not isinstance(ctx, dict):
        raise TypeError("context must be a mapping")

    identity = None
    server = ctx.get("server")
    if isinstance(server, dict):
        identity = server.get("identity")
    if not identity:
        # A top-level identity is still part of the server-prepared context.
        identity = ctx.get("identity")

    if not isinstance(identity, dict) or not identity:
        raise ValueError("a non-empty server-side identity is required")
    return dict(identity)


def _resolve_condition(condition, identity):
    """Resolve identity references in one condition.

    References that would have to come from the request, and identity
    references that do not resolve to a usable value, are marked with
    ``_deny`` so that evaluation fails closed instead of matching everything.
    """
    resolved = dict(condition)
    value = resolved.get("value")

    if isinstance(value, dict):
        if "identity" in value:
            key = value["identity"]
            resolved["value"] = identity.get(key)
            if not key or identity.get(key) in (None, "", [], (), set()):
                resolved["_deny"] = True
        elif "literal" in value:
            resolved["value"] = value["literal"]
        elif "request" in value:
            # Request-supplied values are never trusted for policy scoping.
            resolved["value"] = None
            resolved["_deny"] = True
    elif isinstance(value, str) and value.startswith("$identity."):
        key = value[len("$identity.") :]
        resolved["value"] = identity.get(key)
        if not key or identity.get(key) in (None, "", [], (), set()):
            resolved["_deny"] = True
    return resolved


def _condition_expr(condition):
    """Render one condition as an expression fragment."""
    field = condition.get("field", "")
    op = _OP_TEXT.get(condition.get("op", "eq"), condition.get("op", "eq"))
    value = condition.get("value")
    if isinstance(value, (list, tuple, set)):
        value = ",".join(str(item) for item in value)
    return f"{field} {op} {value}"


def build_predicate(policies, identity):
    """Build one conjunctive predicate from all supplied policies.

    Every policy contributes all of its conditions; policies are stacked with
    AND rather than the last one replacing the others.  A policy with an empty
    condition list is rejected by :func:`parse_policy`; an empty *set* of
    policies yields an empty predicate that every read path fails closed on
    (deny by default, never allow-all).
    """
    if isinstance(policies, dict):
        policies = [policies]
    policies = list(policies)

    if identity is None:
        identity = {}
    if not isinstance(identity, dict):
        raise TypeError("identity must be a mapping")

    conditions = []
    expressions = []
    for policy in policies:
        parsed = parse_policy(policy)
        for condition in parsed:
            resolved = _resolve_condition(condition, identity)
            conditions.append(resolved)
            expressions.append(_condition_expr(resolved))

    return {
        "conditions": conditions,
        "expr": " AND ".join(expressions),
    }


def _text(value):
    """Convert a row value into comparable text."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _clause_match(field, op, expected, row):
    """Evaluate one expression clause against a row."""
    if isinstance(row, dict):
        present = field in row
        actual = row.get(field)
    else:
        present = True
        actual = row

    left = _text(actual)

    if op in ("=", "eq"):
        return left == _text(expected)
    if op in ("!=", "ne"):
        return left != _text(expected)
    if op == "in":
        if isinstance(expected, (list, tuple, set)):
            choices = [_text(part) for part in expected]
        else:
            choices = [part.strip() for part in _text(expected).split(",")]
        choices = [choice for choice in choices if choice]
        return left in choices
    if op == "exists":
        return present and bool(left)
    return False


def _condition_match(condition, row):
    """Evaluate one structured condition against a row.

    Malformed, unconditional, or denied conditions fail closed (never match).
    """
    if not isinstance(condition, dict):
        return False
    if condition.get("_deny"):
        return False
    if not condition.get("field"):
        # A condition that does not even name a field imposes no restriction.
        return False

    op = condition.get("op", "eq")
    if op != "exists" and "value" not in condition:
        # A comparison without any comparison value cannot constrain rows;
        # validate_policy reports it as "unconditional".  Fail closed rather
        # than treating the missing value as an empty-string equality.
        return False

    return _clause_match(
        condition.get("field"), op, condition.get("value"), row
    )


def _eval_expression(expr, row):
    """Evaluate the small expression language used by the predicate."""
    tokens = str(expr).split()
    if not tokens:
        # No expression means no constraint could be built: deny, do not
        # allow the whole table through.
        return False

    outcome = None
    connector = None
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token in ("AND", "OR"):
            connector = token
            index += 1
            continue
        if index + 1 >= len(tokens):
            break

        field = tokens[index]
        op = tokens[index + 1]
        index += 2
        parts = []
        while index < len(tokens) and tokens[index] not in ("AND", "OR"):
            parts.append(tokens[index])
            index += 1

        current = _clause_match(field, op, " ".join(parts), row)
        if outcome is None:
            outcome = current
        elif connector == "OR":
            outcome = outcome or current
        else:
            outcome = outcome and current
        connector = None

    if outcome is None:
        return False
    return bool(outcome)


def _row_allowed(predicate, row):
    """Apply the single authoritative policy constraint to one row.

    Structured conditions are evaluated directly so rendered expression text
    (including identity/literal values) cannot be re-parsed as operators.
    Expression-only predicates remain supported for hand-built predicates.
    Everything empty or unrecognizable fails closed.
    """
    if not isinstance(predicate, dict):
        raise TypeError("predicate must be a mapping")

    conditions = predicate.get("conditions")
    if isinstance(conditions, list) and conditions:
        return all(_condition_match(condition, row) for condition in conditions)

    expr = predicate.get("expr")
    if expr is not None and str(expr).strip():
        return _eval_expression(expr, row)

    return False


def _expr_from_conditions(conditions):
    """Render a condition list as one expression."""
    return " AND ".join(_condition_expr(condition) for condition in conditions)


def apply(rows, predicate):
    """Apply a predicate to individual rows."""
    if not isinstance(predicate, dict):
        raise TypeError("predicate must be a mapping")

    working = list(rows)
    order_by = predicate.get("order_by")
    if order_by:
        working.sort(
            key=lambda row: (row.get(order_by) is None, row.get(order_by))
            if isinstance(row, dict)
            else (True, row)
        )

    offset = predicate.get("offset") or 0
    if offset:
        working = working[int(offset) :]

    limit = predicate.get("limit")
    if limit is not None:
        working = working[: int(limit)]

    return [row for row in working if _row_allowed(predicate, row)]


def _number(value):
    """Return a numeric value suitable for an aggregate."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return value
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0


def _aggregate(rows, agg):
    """Aggregate already-prepared rows."""
    if isinstance(agg, str):
        if agg == "count":
            return {"count": len(rows)}
        if agg.startswith("sum:"):
            field = agg.split(":", 1)[1]
            return {"sum": sum(_number(row.get(field)) for row in rows)}
        if agg.startswith("avg:"):
            field = agg.split(":", 1)[1]
            if not rows:
                return {"avg": 0}
            total = sum(_number(row.get(field)) for row in rows)
            return {"avg": total / len(rows)}
        raise ValueError("unsupported aggregate")

    if isinstance(agg, dict):
        op = agg.get("op", "count")
        field = agg.get("field")
        if op == "count":
            return _aggregate(rows, "count")
        if op == "sum" and field:
            return _aggregate(rows, "sum:" + str(field))
        if op == "avg" and field:
            return _aggregate(rows, "avg:" + str(field))

    raise ValueError("unsupported aggregate")


def _scoped_rows(rows, predicate):
    """Filter rows through the policy shared by every read path."""
    return apply(rows, predicate)


def apply_aggregate(rows, predicate, agg):
    """Run an aggregate over the policy-scoped read path."""
    scoped = _scoped_rows(rows, predicate)
    return _aggregate(scoped, agg)


def apply_export(rows, predicate):
    """Return the policy-scoped rows for the export path."""
    scoped = _scoped_rows(rows, predicate)
    return [dict(row) if isinstance(row, dict) else row for row in scoped]


def validate_policy(policy):
    """Return the list of problems found in a policy declaration."""
    issues = []
    if not isinstance(policy, (dict, list, tuple)):
        return ["policy must be a mapping"]

    if isinstance(policy, dict) and policy.get("identity_source") == "request":
        issues.append("identity_from_request")

    raw_conditions = (
        policy.get("conditions") if isinstance(policy, dict) else policy
    )
    if isinstance(raw_conditions, (list, tuple)) and not raw_conditions:
        issues.append("empty_policy")

    try:
        conditions = parse_policy(policy)
    except (TypeError, ValueError) as exc:
        return issues + ["policy_unreadable: " + str(exc)]

    for condition in conditions:
        if not isinstance(condition, dict):
            issues.append("condition_not_mapping")
            continue

        if condition.get("source") == "request":
            issues.append("identity_from_request")
        value = condition.get("value")
        if isinstance(value, dict) and "request" in value:
            issues.append("identity_from_request")

        if not condition.get("field"):
            issues.append("unconditional")
        elif "value" not in condition:
            issues.append("unconditional")

        op = condition.get("op", "eq")
        if op in ("true", "always"):
            issues.append("unconditional")
        elif op not in _SUPPORTED_OPS:
            issues.append("unsupported_operator: " + str(op))

    return issues


def query_batch(queries, policy, identity):
    """Evaluate several queries against one shared policy.

    Each query is evaluated independently against its own rows and pagination
    options; no result is cached or reused between requests.  Only the
    whitelisted pagination keys are taken from a query, so request-supplied
    ``expr``/``conditions``/``identity``/``policy`` keys cannot weaken the
    server-built predicate.
    """
    if not isinstance(queries, (list, tuple)):
        raise TypeError("queries must be a list")

    policies = [policy] if isinstance(policy, dict) else policy
    predicate = build_predicate(policies, identity)

    outcomes = {}
    for index, query in enumerate(queries):
        if not isinstance(query, dict):
            query = {"rows": query}
        query_id = query.get("id", index)

        local = dict(predicate)
        for key in ("limit", "offset", "order_by"):
            if key in query:
                local[key] = query[key]

        outcomes[query_id] = apply(query.get("rows", []), local)

    return outcomes
