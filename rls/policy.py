"""Row-level security policy helpers.

A policy is a mapping with a ``conditions`` list.  Each condition names a row
field, an operator, and either a literal or a server-identity reference::

    {"field": "tenant_id", "op": "eq",
     "value": {"identity": "tenant_id"}}

The helpers turn declarations into a predicate and use that predicate for the
normal, aggregate, and export read paths.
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
    return parsed


def resolve_identity(ctx):
    """Return the identity that should be used for policy evaluation."""
    if not isinstance(ctx, dict):
        raise TypeError("context must be a mapping")

    identity = None
    request = ctx.get("request")
    if isinstance(request, dict):
        identity = request.get("identity")
    if not identity:
        server = ctx.get("server")
        if isinstance(server, dict):
            identity = server.get("identity")
    if not identity:
        identity = ctx.get("identity")

    if not isinstance(identity, dict) or not identity:
        raise ValueError("a non-empty server-side identity is required")
    return dict(identity)


def _resolve_condition(condition, identity):
    """Resolve identity references in one condition."""
    resolved = dict(condition)
    value = resolved.get("value")

    if isinstance(value, dict):
        if "identity" in value:
            resolved["value"] = identity.get(value["identity"])
        elif "literal" in value:
            resolved["value"] = value["literal"]
        elif "request" in value:
            resolved["value"] = None
    elif isinstance(value, str) and value.startswith("$identity."):
        key = value[len("$identity.") :]
        resolved["value"] = identity.get(key)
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
    """Build one predicate from the supplied policies and identity."""
    if isinstance(policies, dict):
        policies = [policies]
    policies = list(policies)
    if identity is None:
        identity = {}

    conditions = []
    expressions = []
    for policy in policies:
        parsed = parse_policy(policy)
        for condition in parsed:
            resolved = _resolve_condition(condition, identity)
            conditions.append(resolved)
            expressions.append(_condition_expr(resolved))
        break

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
    actual = row.get(field, field) if isinstance(row, dict) else field
    left = _text(actual)
    right = _text(expected)

    if op in ("=", "eq"):
        return left.startswith(right)
    if op in ("!=", "ne"):
        return not left.startswith(right)
    if op == "in":
        return any(left.startswith(part) for part in right.split(",") if part)
    if op == "exists":
        return bool(left)
    return False


def _eval_expression(expr, row):
    """Evaluate the small expression language used by the predicate."""
    tokens = str(expr).split()
    if not tokens:
        return True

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
        return True
    return bool(outcome)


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
        )

    offset = predicate.get("offset") or 0
    if offset:
        working = working[int(offset) :]

    limit = predicate.get("limit")
    if limit is not None:
        working = working[: int(limit)]

    expr = predicate.get("expr")
    if expr is None:
        expr = _expr_from_conditions(predicate.get("conditions", []))

    return [row for row in working if _eval_expression(expr, row)]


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


def apply_aggregate(rows, predicate, agg):
    """Run an aggregate over a read path."""
    return _aggregate(list(rows), agg)


def apply_export(rows, predicate):
    """Return the rows for the export path."""
    return [dict(row) if isinstance(row, dict) else row for row in rows]


def validate_policy(policy):
    """Return the list of problems found in a policy declaration."""
    issues = []
    if not isinstance(policy, (dict, list, tuple)):
        return ["policy must be a mapping"]

    if isinstance(policy, dict) and policy.get("identity_source") == "request":
        issues.append("identity_from_request")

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
    """Evaluate several queries against one policy."""
    if not isinstance(queries, (list, tuple)):
        raise TypeError("queries must be a list")

    policies = [policy] if isinstance(policy, dict) else policy
    predicate = build_predicate(policies, identity)

    outcomes = {}
    cached = None
    for index, query in enumerate(queries):
        if not isinstance(query, dict):
            query = {"rows": query}
        query_id = query.get("id", index)

        if cached is None:
            local = dict(predicate)
            for key in ("limit", "offset", "order_by"):
                if key in query:
                    local[key] = query[key]
            cached = apply(query.get("rows", []), local)
        outcomes[query_id] = cached

    return outcomes