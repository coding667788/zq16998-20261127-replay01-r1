"""JSON loading and semantic validation for guardmerge requests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Sequence, Tuple

from .bdd import BDDManager, TRUE
from .errors import InputError
from .model import Case, FieldSpec, Node, Program, Query


KIND_ALIASES = {
    "eq": "eq",
    "equal": "eq",
    "equals": "eq",
    "equality": "eq",
    "field_equals": "eq",
    "field_eq": "eq",
    "verified": "verified",
    "is_verified": "verified",
    "has_verified": "verified",
    "trusted": "verified",
    "trusted_step": "verified",
    "check_verified": "verified",
    "verification_bit": "verified",
    "verify": "verify",
    "verification": "verify",
    "verification_step": "verify",
    "execute_verification": "verify",
    "run_verification": "verify",
    "run_step": "verify",
    "result": "result",
    "leaf": "result",
    "return": "result",
    "terminal": "result",
    "allow": "result",
    "deny": "result",
    "approve": "result",
    "reject": "result",
}

TRUE_KEYS = (
    "true_target",
    "target_true",
    "true_branch",
    "then",
    "true",
    "on_true",
    "if_true",
    "yes",
    "success",
    "on_success",
    "if_success",
    "pass",
    "on_pass",
    "if_pass",
)
FALSE_KEYS = (
    "false_target",
    "target_false",
    "false_branch",
    "else",
    "false",
    "on_false",
    "if_false",
    "no",
    "failure",
    "on_failure",
    "if_failure",
    "fail",
    "on_fail",
    "if_fail",
)


def load_request_file(path: str | Path) -> Dict[str, Any]:
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise InputError(f"cannot read request file {p}: {exc}") from exc
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InputError(
            f"invalid JSON: {exc.msg}",
            path=f"$line-{exc.lineno}-col-{exc.colno}",
            details={"lineno": exc.lineno, "colno": exc.colno},
        ) from exc
    return obj


def parse_case(obj: Any, *, source_name: str = "<request>") -> Case:
    if not isinstance(obj, dict):
        raise InputError("top-level JSON value must be an object", path="$")

    options = _as_dict(_first(obj, ["options", "settings"], {}), "$.options")
    strict_limits = bool(options.get("strict_limits", obj.get("strict_limits", True)))

    field_specs = _parse_fields(obj, options, strict_limits=strict_limits)
    fields_by_name = {spec.name: spec for spec in field_specs}

    manager = BDDManager()
    sized_fields: List[FieldSpec] = []
    for spec in field_specs:
        state_count = len(spec.states)
        bit_count = max(0, (state_count - 1).bit_length())
        bit_variables: List[Tuple[int, int]] = []
        # Most significant bit gets the lowest variable id so low-edge traversal
        # is binary order.  The verification bit follows its field's input bits
        # for BDD locality; witness extraction does not assume a prefix layout.
        for bit in range(bit_count - 1, -1, -1):
            variable = manager.new_variables(1).start
            bit_variables.append((variable, bit))
        verified_variable = manager.new_variables(1).start
        sized_fields.append(
            FieldSpec(
                name=spec.name,
                values=spec.values,
                states=spec.states,
                state_index=dict(spec.state_index),
                bit_variables=tuple(bit_variables),
                verified_variable=verified_variable,
            )
        )
    field_specs = tuple(sized_fields)
    fields_by_name = {spec.name: spec for spec in field_specs}

    verification_tables = _as_dict(
        _first(obj, ["verification_tables", "verify_tables", "tables"], {}),
        "$.verification_tables",
    )

    programs_obj = _as_dict(_first(obj, ["programs"], obj), "$.programs")
    old_raw = _first(
        programs_obj,
        ["old", "base", "reference", "old_program"],
        _first(obj, ["old_program", "base_program", "reference_program"], None),
    )
    candidate_raw = _first(
        programs_obj,
        ["candidate", "new", "candidate_program"],
        _first(obj, ["candidate_program", "new_program"], None),
    )
    if old_raw is None:
        raise InputError("missing old/base program", path="$.programs.old")
    if candidate_raw is None:
        raise InputError("missing candidate program", path="$.programs.candidate")

    old_program = _parse_program(
        old_raw, "old", fields_by_name, verification_tables, "$.programs.old"
    )
    candidate_program = _parse_program(
        candidate_raw,
        "candidate",
        fields_by_name,
        verification_tables,
        "$.programs.candidate",
    )

    manifest = _parse_manifest(obj)
    manifest_verified = tuple(_as_str_list(manifest.get("required_verified", ())))
    manifest_approvals = tuple(_as_str_list(manifest.get("required_approvals", ())))

    approval_set = set(manifest_approvals)
    for program in (old_program, candidate_program):
        for node in program.nodes.values():
            approval_set.update(node.approvals)
    raw_queries = _first(obj, ["queries", "query", "checks", "uses", "public_uses"], [])
    if isinstance(raw_queries, dict):
        raw_queries = [raw_queries]
    if not isinstance(raw_queries, list):
        raise InputError("queries must be an array", path="$.queries")

    query_objects: List[Query] = []
    for i, raw_query in enumerate(raw_queries):
        query = _parse_query(raw_query, i, fields_by_name, manifest)
        query_objects.append(query)
        approval_set.update(query.required_approvals)

    extra_approvals = _as_str_list(_first(obj, ["approval_names", "approval_bits", "signoff_names"], []))
    approval_set.update(extra_approvals)
    approval_names = tuple(sorted(approval_set))
    approval_index = {name: i for i, name in enumerate(approval_names)}

    default_budget = _first_non_none(
        obj.get("budget"),
        obj.get("step_budget"),
        obj.get("step_limit"),
        options.get("budget"),
    )
    if default_budget is None:
        default_budget = max(len(old_program.nodes), len(candidate_program.nodes))
    default_budget = _parse_budget(default_budget, "$.budget")

    case = Case(
        fields=field_specs,
        field_by_name=fields_by_name,
        manager=manager,
        legal_bdd=TRUE,
        approval_names=approval_names,
        approval_index=approval_index,
        old=old_program,
        candidate=candidate_program,
        queries=tuple(query_objects),
        budget=default_budget,
        required_verified=manifest_verified,
        required_approvals=manifest_approvals,
        mode=str(_first(obj, ["mode"], options.get("mode", "full"))),
        options=dict(options),
        source_name=source_name,
    )

    for name in manifest_verified:
        if name not in fields_by_name:
            raise InputError(f"manifest requires verification for unknown field {name!r}")
    for query in query_objects:
        for name in query.required_verified:
            if name not in fields_by_name:
                raise InputError(f"query requires verification for unknown field {name!r}", path=f"$.queries")

    legal_bdd = _parse_legal_constraints(obj, case)
    case.legal_bdd = legal_bdd
    return case


def _parse_fields(obj: Dict[str, Any], options: Dict[str, Any], *, strict_limits: bool) -> List[FieldSpec]:
    raw_fields = _first_non_none(obj.get("fields"), obj.get("field_definitions"), obj.get("enums"))
    if raw_fields is None:
        raise InputError("missing fields", path="$.fields")

    if isinstance(raw_fields, dict):
        fields_iter: List[Tuple[str, Any]] = list(raw_fields.items())
    elif isinstance(raw_fields, list):
        fields_iter = []
        for item in raw_fields:
            if isinstance(item, str):
                fields_iter.append((item, []))
            elif isinstance(item, dict):
                name = _first(item, ["name", "field", "id"], None)
                if not isinstance(name, str) or not name:
                    raise InputError("field definition is missing a string name", path="$.fields")
                values = _first(item, ["values", "enum", "choices", "domain"], [])
                fields_iter.append((name, values))
            else:
                raise InputError("field definitions must be strings or objects", path="$.fields")
    else:
        raise InputError("fields must be an array or object", path="$.fields")

    if strict_limits and len(fields_iter) > 22:
        raise InputError("guardmerge supports at most 22 fields", path="$.fields")

    value_order = str(
        _first_non_none(obj.get("value_order"), options.get("value_order"), "lexicographic")
    ).lower()
    absent_position = str(
        _first_non_none(
            obj.get("absent_position"),
            options.get("absent_position"),
            "first",
        )
    ).lower()

    result: List[FieldSpec] = []
    seen = set()
    for field_index, (name, raw_values) in enumerate(fields_iter):
        path = f"$.fields[{field_index}]"
        if not isinstance(name, str) or not name:
            raise InputError("field name must be a non-empty string", path=path)
        if name in seen:
            raise InputError(f"duplicate field {name!r}", path=path)
        seen.add(name)

        if isinstance(raw_values, dict) and "values" in raw_values:
            raw_values = raw_values["values"]
        if not isinstance(raw_values, (list, tuple)):
            raise InputError(f"field {name!r} values must be an array", path=f"{path}.values")
        values: List[Any] = []
        for value in raw_values:
            if value is None:
                raise InputError(
                    f"null is reserved for the unprovided state of field {name!r}",
                    path=f"{path}.values",
                )
            if isinstance(value, (dict, list)):
                raise InputError(f"enum value for {name!r} must be a scalar", path=f"{path}.values")
            if value not in values:
                values.append(value)

        if strict_limits and len(values) > 5:
            raise InputError(f"field {name!r} has more than five enum values", path=f"{path}.values")

        if value_order in ("lexicographic", "lex", "string"):
            ordered_values = tuple(sorted(values, key=lambda v: str(v)))
        elif value_order in ("declared", "enum", "input", "definition"):
            ordered_values = tuple(values)
        else:
            raise InputError(f"unknown value_order {value_order!r}", path="$.value_order")

        if absent_position in ("first", "before"):
            states = (None,) + ordered_values
        elif absent_position in ("last", "after"):
            states = ordered_values + (None,)
        else:
            raise InputError(f"unknown absent_position {absent_position!r}", path="$.absent_position")

        state_index = {state: i for i, state in enumerate(states)}
        result.append(
            FieldSpec(
                name=name,
                values=ordered_values,
                states=states,
                state_index=state_index,
                bit_variables=(),
                verified_variable=-1,
            )
        )
    return result


def _parse_manifest(obj: Dict[str, Any]) -> Dict[str, Any]:
    manifest = _first(obj, ["manifest", "authorization", "policy", "requirements"], {})
    if manifest is None:
        return {}
    if not isinstance(manifest, dict):
        raise InputError("manifest must be an object", path="$.manifest")
    required_verified = _first(
        manifest,
        ["required_verified", "required_verifications", "require_verified", "verified_bits"],
        obj.get("required_verified", []),
    )
    required_approvals = _first(
        manifest,
        ["required_approvals", "required_approval", "approval_bits", "require_approvals", "signoff_bits"],
        obj.get("required_approvals", []),
    )
    return {
        "required_verified": _as_str_list(required_verified, path="$.manifest.required_verified"),
        "required_approvals": _as_str_list(required_approvals, path="$.manifest.required_approvals"),
    }


def _parse_query(
    raw_query: Any,
    index: int,
    fields_by_name: Mapping[str, FieldSpec],
    manifest: Mapping[str, Any],
) -> Query:
    path = f"$.queries[{index}]"
    if raw_query is None:
        raw_query = {}
    if not isinstance(raw_query, dict):
        raise InputError("query must be an object", path=path)

    query_id = _first(raw_query, ["id", "name", "query_id"], f"q{index + 1}")
    if not isinstance(query_id, str):
        query_id = str(query_id)

    fixed_raw: Any = {}
    for key in (
        "fixed",
        "fix",
        "fixed_fields",
        "public_values",
        "public_input",
        "input",
        "assignment",
        "values",
        "fields",
        "public_fields",
        "public",
    ):
        candidate = raw_query.get(key)
        if isinstance(candidate, dict):
            fixed_raw = candidate
            break
    if not isinstance(fixed_raw, dict):
        raise InputError("query fixed fields must be an object", path=f"{path}.fixed")

    fixed: Dict[str, Any] = {}
    for name, value in fixed_raw.items():
        if name not in fields_by_name:
            raise InputError(f"query fixes unknown field {name!r}", path=f"{path}.fixed.{name}")
        spec = fields_by_name[name]
        if value not in spec.state_index:
            raise InputError(
                f"invalid value {value!r} for field {name!r}",
                path=f"{path}.fixed.{name}",
            )
        fixed[name] = value

    # Also accept {"id": "...", "role": "admin"} without a wrapping object.
    reserved_query_keys = {
        "id", "name", "query_id", "fixed", "fix", "fixed_fields", "public_values",
        "public_input", "input", "assignment", "values", "fields", "public",
        "budget", "step_budget", "step_limit", "required_verified",
        "required_verifications", "require_verified", "required_approvals",
        "required_approval", "require_approvals", "public_fields",
    }
    for name, value in raw_query.items():
        if name in reserved_query_keys or name not in fields_by_name or name in fixed:
            continue
        spec = fields_by_name[name]
        if value not in spec.state_index:
            raise InputError(f"invalid value {value!r} for field {name!r}", path=f"{path}.{name}")
        fixed[name] = value

    budget_value = _first_non_none(
        raw_query.get("budget"), raw_query.get("step_budget"), raw_query.get("step_limit")
    )
    budget = None if budget_value is None else _parse_budget(budget_value, f"{path}.budget")

    req_verified = tuple(
        _as_str_list(
            _first(
                raw_query,
                ["required_verified", "required_verifications", "require_verified"],
                manifest.get("required_verified", ()),
            )
        )
    )
    req_approvals = tuple(
        _as_str_list(
            _first(
                raw_query,
                ["required_approvals", "required_approval", "require_approvals"],
                manifest.get("required_approvals", ()),
            )
        )
    )
    return Query(
        id=query_id,
        fixed=fixed,
        budget=budget,
        required_verified=req_verified,
        required_approvals=req_approvals,
    )


def _parse_program(
    raw: Any,
    name: str,
    fields_by_name: Mapping[str, FieldSpec],
    verification_tables: Mapping[str, Any],
    path: str,
) -> Program:
    if isinstance(raw, list):
        raw = {"nodes": raw}
    if not isinstance(raw, dict):
        raise InputError("program must be an object or node array", path=path)

    entry = _first(raw, ["entry", "start", "root", "entry_node"], None)
    raw_nodes = _first(raw, ["nodes", "steps", "graph"], None)
    if raw_nodes is None:
        # Allow a program object to map node ids directly while reserving known keys.
        reserved = {"entry", "start", "root", "entry_node", "nodes", "steps", "graph", "name", "id"}
        maybe_nodes = {k: v for k, v in raw.items() if k not in reserved and isinstance(v, dict)}
        if maybe_nodes:
            raw_nodes = maybe_nodes
        else:
            raise InputError("program is missing nodes", path=path)

    nodes: Dict[str, Node] = {}
    if isinstance(raw_nodes, dict):
        node_iter = []
        for node_id, node_body in raw_nodes.items():
            if not isinstance(node_body, dict):
                raise InputError("node must be an object", path=f"{path}.nodes.{node_id}")
            body = dict(node_body)
            body.setdefault("id", node_id)
            node_iter.append(body)
    elif isinstance(raw_nodes, list):
        node_iter = raw_nodes
    else:
        raise InputError("program nodes must be an array or object", path=f"{path}.nodes")

    for i, raw_node in enumerate(node_iter):
        node = _parse_node(raw_node, i, fields_by_name, verification_tables, path)
        if node.id in nodes:
            raise InputError(f"duplicate node id {node.id!r}", path=f"{path}.nodes")
        nodes[node.id] = node

    if entry is None:
        # Convenient for one-node graphs or arrays whose first node is entry.
        entry = next(iter(nodes)) if len(nodes) == 1 else None
    elif not isinstance(entry, str):
        entry = _node_ref(entry, f"{path}.entry")
    if not isinstance(entry, str) or entry not in nodes:
        raise InputError(f"program {name!r} has no valid entry node", path=f"{path}.entry")

    for node in nodes.values():
        if node.kind != "result":
            for port, target in (("true/then/success", node.true_target), ("false/else/failure", node.false_target)):
                if target is None or target == "":
                    raise InputError(
                        f"node {node.id!r} is missing branch {port!r}",
                        path=f"{path}.nodes.{node.id}",
                    )
                if target not in nodes:
                    raise InputError(
                        f"node {node.id!r} references undeclared branch target {target!r}",
                        path=f"{path}.nodes.{node.id}",
                        details={"node": node.id, "target": target},
                    )

    _assert_dag(name, entry, nodes, path)
    return Program(name=name, entry=entry, nodes=nodes)


def _parse_node(
    raw_node: Dict[str, Any],
    index: int,
    fields_by_name: Mapping[str, FieldSpec],
    verification_tables: Mapping[str, Any],
    program_path: str,
) -> Node:
    node_id = _first(raw_node, ["id", "node_id", "name"], None)
    if node_id is None:
        node_id = f"node{index}"
    else:
        node_id = _node_ref(node_id, f"{program_path}.nodes[{index}]")
    if not isinstance(node_id, str) or not node_id:
        raise InputError(
            "node id must be a non-empty string or integer",
            path=f"{program_path}.nodes[{index}]",
        )
    path = f"{program_path}.nodes.{node_id}"

    raw_kind = str(_first(raw_node, ["kind", "type", "op", "node_type"], "")).strip().lower()
    if not raw_kind:
        if "decision" in raw_node or "result" in raw_node or "outcome" in raw_node:
            raw_kind = "result"
        else:
            raise InputError(f"node {node_id!r} is missing kind/type", path=path)
    kind = KIND_ALIASES.get(raw_kind)
    if kind is None:
        raise InputError(f"node {node_id!r} has unknown kind {raw_kind!r}", path=path)

    # A node may literally be kind "allow"/"deny".
    literal_decision = None
    if raw_kind in ("allow", "approve"):
        kind = "result"
        literal_decision = "allow"
    elif raw_kind in ("deny", "reject"):
        kind = "result"
        literal_decision = "deny"

    field_name = _first(raw_node, ["field", "field_name", "variable"], None)
    if kind in ("eq", "verified", "verify"):
        if not isinstance(field_name, str) or field_name not in fields_by_name:
            raise InputError(
                f"node {node_id!r} references non-existent field {field_name!r}",
                path=f"{path}.field",
            )

    expected_value = _first(raw_node, ["value", "equals", "expected", "to"], None)
    if kind == "eq" and "value" not in raw_node and "equals" not in raw_node and "expected" not in raw_node and "to" not in raw_node:
        # Maybe {"field":"f","eq":"x"}.
        expected_value = raw_node.get("eq")
    if kind == "eq":
        spec = fields_by_name[field_name]
        if expected_value not in spec.state_index:
            raise InputError(
                f"equality node {node_id!r} uses invalid value {expected_value!r} for field {field_name!r}",
                path=f"{path}.value",
            )

    branches = raw_node.get("branches") if isinstance(raw_node.get("branches"), dict) else {}
    true_target = _first(raw_node, TRUE_KEYS, None)
    if true_target is None:
        true_target = _first(branches, TRUE_KEYS, None)
    false_target = _first(raw_node, FALSE_KEYS, None)
    if false_target is None:
        false_target = _first(branches, FALSE_KEYS, None)
    if true_target is not None:
        true_target = _node_ref(true_target, f"{path}.branch")
    if false_target is not None:
        false_target = _node_ref(false_target, f"{path}.branch")

    decision = None
    approvals: Tuple[str, ...] = ()
    pass_values: Tuple[Any, ...] = ()

    if kind == "result":
        decision_value = literal_decision or _first(
            raw_node, ["decision", "result", "outcome", "effect", "verdict"], None
        )
        if decision_value is None and "allow" in raw_node:
            decision_value = "allow" if raw_node.get("allow") else "deny"
        if decision_value is None and "authorized" in raw_node:
            decision_value = "allow" if raw_node.get("authorized") else "deny"
        if isinstance(decision_value, bool):
            decision_value = "allow" if decision_value else "deny"
        if isinstance(decision_value, str):
            dv = decision_value.strip().lower()
            if dv in ("allow", "allowed", "permit", "permitted", "approve", "approved", "yes"):
                decision = "allow"
            elif dv in ("deny", "denied", "reject", "rejected", "refuse", "refused", "no"):
                decision = "deny"
        if decision is None:
            raise InputError(f"result node {node_id!r} has no valid allow/deny decision", path=f"{path}.decision")
        approvals = tuple(_as_str_list(
            _first(
                raw_node,
                ["approvals", "approval_bits", "signoffs", "signoff_bits", "generated_approvals"],
                [],
            )
        ))
    elif kind == "verify":
        spec = fields_by_name[field_name]
        pass_values = _resolve_pass_values(raw_node, spec, verification_tables, path)

    return Node(
        id=node_id,
        kind=kind,
        field_name=field_name if kind in ("eq", "verified", "verify") else None,
        expected_value=expected_value if kind == "eq" else None,
        true_target=true_target,
        false_target=false_target,
        decision=decision,
        approvals=approvals,
        pass_values=pass_values,
        raw_kind=raw_kind,
    )


def _resolve_pass_values(
    raw_node: Dict[str, Any],
    spec: FieldSpec,
    verification_tables: Mapping[str, Any],
    path: str,
) -> Tuple[Any, ...]:
    explicit = _first_non_none(
        raw_node.get("pass_values"),
        raw_node.get("accept"),
        raw_node.get("accepted_values"),
        raw_node.get("allowed_values"),
        raw_node.get("pass"),
    )
    table = raw_node.get("table")
    step_name = _first(raw_node, ["step", "verification_step", "table_name"], None)

    if explicit is not None:
        values = explicit
    elif isinstance(table, list):
        values = table
    else:
        table_mapping: Mapping[str, Any] | None = None
        if isinstance(table, str):
            table_mapping = verification_tables.get(table)
            if table_mapping is None:
                raise InputError(f"verification table {table!r} is not declared", path=f"{path}.table")
        elif isinstance(table, dict):
            table_mapping = table
        elif isinstance(step_name, str) and step_name in verification_tables:
            table_mapping = verification_tables[step_name]
        else:
            table_mapping = None

        if table_mapping is None:
            # An explicit trusted verification step passes for every declared
            # enum value; absence still fails by interpreter rule.
            values = list(spec.values)
        elif isinstance(table_mapping, dict):
            if "pass" in table_mapping or "accept" in table_mapping:
                values = _first(table_mapping, ["pass", "accept", "pass_values"], [])
            else:
                values = []
                for value, outcome in table_mapping.items():
                    if isinstance(outcome, str):
                        passes = outcome.lower() in ("pass", "passed", "ok", "true", "yes", "allow")
                    else:
                        passes = bool(outcome)
                    if passes:
                        values.append(value)
        elif isinstance(table_mapping, list):
            values = table_mapping
        else:
            raise InputError("verification table must be an object or array", path=f"{path}.table")

    if isinstance(values, str):
        values = [values]
    if not isinstance(values, (list, tuple)):
        raise InputError("verify pass values must be an array", path=f"{path}.pass_values")

    normalized: List[Any] = []
    for value in values:
        if value is None:
            raise InputError("an absent field can never pass verification", path=f"{path}.pass_values")
        if value not in spec.state_index:
            raise InputError(
                f"verify node lists unknown enum value {value!r} for field {spec.name!r}",
                path=f"{path}.pass_values",
            )
        if value not in normalized:
            normalized.append(value)
    return tuple(normalized)


def _assert_dag(name: str, entry: str, nodes: Mapping[str, Node], path: str) -> None:
    successors: Dict[str, List[str]] = {node_id: [] for node_id in nodes}
    for node in nodes.values():
        if node.kind != "result":
            for target in (node.true_target, node.false_target):
                if target is not None:
                    successors[node.id].append(target)

    color = {node_id: 0 for node_id in nodes}  # 0=unvisited, 1=on stack, 2=done
    stack: List[str] = []

    def visit(node_id: str) -> None:
        color[node_id] = 1
        stack.append(node_id)
        for target in successors[node_id]:
            if color[target] == 0:
                visit(target)
            elif color[target] == 1:
                start = stack.index(target)
                cycle = stack[start:] + [target]
                raise InputError(
                    f"program {name!r} contains a cycle: {' -> '.join(cycle)}",
                    path=path,
                    details={"cycle": cycle},
                )
        stack.pop()
        color[node_id] = 2

    # Validate disconnected nodes as well as the reachable entry graph.
    for node_id in nodes:
        if color[node_id] == 0:
            visit(node_id)


def _parse_legal_constraints(obj: Dict[str, Any], case: Case) -> int:
    manager = case.manager
    predicate = TRUE
    locations: List[Any] = []

    legal = _first(obj, ["legal_inputs", "legal", "input_constraints"], None)
    if isinstance(legal, list):
        locations.append(legal)
    elif isinstance(legal, dict):
        for key in ("constraints", "all", "rules"):
            if isinstance(legal.get(key), list):
                locations.append(legal[key])
        for key in ("equal", "equals", "equality", "equalities"):
            equal = legal.get(key)
            if isinstance(equal, dict):
                for field_name, value in equal.items():
                    locations.append([{"kind": "equal", "field": field_name, "value": value}])
            elif isinstance(equal, list):
                locations.append([dict(item, kind="equal") if isinstance(item, dict) else item for item in equal])
        for key in ("implications", "implies"):
            if isinstance(legal.get(key), list):
                locations.append([dict(item, kind="implies") if isinstance(item, dict) and "kind" not in item else item for item in legal[key]])
        for key in ("mutex", "mutual_exclusion", "exclusive"):
            value = legal.get(key)
            if isinstance(value, list):
                # It can be a list of constraints or one field/value structure.
                if value and all(isinstance(x, dict) and ("field" in x or "literals" in x or "a" in x) for x in value):
                    locations.append([dict(item, kind="mutex") if isinstance(item, dict) and "kind" not in item else item for item in value])
                else:
                    locations.append([{"kind": "mutex", "literals": value}])
    elif legal is not None:
        raise InputError("legal_inputs must be an object or array", path="$.legal_inputs")

    constraints = obj.get("constraints")
    if isinstance(constraints, list):
        locations.append(constraints)
    equal_top = obj.get("equal")
    if isinstance(equal_top, dict):
        locations.append([{"kind": "equal", "field": k, "value": v} for k, v in equal_top.items()])

    for group in locations:
        if not isinstance(group, list):
            continue
        for i, raw_constraint in enumerate(group):
            path = f"$.constraints[{i}]"
            predicate = manager.and_(predicate, _constraint_predicate(raw_constraint, case, path))

    # Always intersect with the exact finite domain.
    domain_predicate = TRUE
    for spec in case.fields:
        field_domain = manager.or_all([case.state_predicate(spec.name, state) for state in spec.states])
        domain_predicate = manager.and_(domain_predicate, field_domain)
    return manager.and_(domain_predicate, predicate)


def _constraint_predicate(raw: Any, case: Case, path: str) -> int:
    if not isinstance(raw, dict):
        raise InputError("constraint must be an object", path=path)
    kind = str(_first(raw, ["kind", "type", "constraint"], "")).lower()
    if kind in ("eq", "equal", "equality", "equals") or (
        "field" in raw and any(key in raw for key in ("value", "equals", "is")) and not kind
    ):
        literal = _literal_predicate(raw, case, path)
        return literal
    if kind in ("implies", "implication", "if_then"):
        if_raw = _first(raw, ["if", "premise", "condition", "when"], None)
        then_raw = _first(raw, ["then", "conclusion", "implies", "result"], None)
        if if_raw is None:
            if_raw = {
                "field": raw.get("if_field", raw.get("field")),
                "value": raw.get("if_value", raw.get("value")),
            }
        if then_raw is None:
            then_raw = {
                "field": raw.get("then_field"),
                "value": raw.get("then_value"),
            }
        a = _literal_predicate(if_raw, case, f"{path}.if")
        b = _literal_predicate(then_raw, case, f"{path}.then")
        return case.manager.implies(a, b)
    if kind in ("mutex", "mutually_exclusive", "not_both", "exclusion"):
        literals_raw = (
            raw.get("literals")
            or raw.get("assignments")
            or raw.get("conditions")
            or raw.get("pairs")
            or raw.get("items")
        )
        if literals_raw is None:
            if "a" in raw and "b" in raw:
                literals_raw = [raw["a"], raw["b"]]
            elif "fields" in raw:
                fields = raw["fields"]
                value = raw.get("value")
                if not isinstance(fields, list) or len(fields) < 2:
                    raise InputError("mutex fields must be an array with at least two fields", path=path)
                if value is None and "values" not in raw:
                    # Mutex on providedness: no two named fields may be present.
                    literals_raw = [{"field": f, "provided": True} for f in fields]
                else:
                    values = raw.get("values", [value] * len(fields))
                    if len(values) != len(fields):
                        raise InputError("mutex values must align with fields", path=path)
                    literals_raw = [{"field": f, "value": v} for f, v in zip(fields, values)]
            else:
                raise InputError("mutex constraint needs a/b, literals, or fields", path=path)
        if not isinstance(literals_raw, list) or len(literals_raw) < 2:
            raise InputError("mutex requires at least two literals", path=path)
        literals = [_literal_predicate(item, case, f"{path}.literals[{j}]") for j, item in enumerate(literals_raw)]
        at_most_one = bool(raw.get("at_most_one", len(literals_raw) > 2))
        if at_most_one:
            # Every pair cannot both hold.
            result = TRUE
            for i in range(len(literals)):
                for j in range(i + 1, len(literals)):
                    result = case.manager.and_(result, case.manager.not_(case.manager.and_(literals[i], literals[j])))
            return result
        if len(literals) != 2:
            raise InputError("binary mutex requires exactly two literals or at_most_one=true", path=path)
        return case.manager.not_(case.manager.and_(literals[0], literals[1]))

    raise InputError(f"unknown constraint kind {kind!r}", path=path)


def _literal_predicate(raw: Any, case: Case, path: str) -> int:
    if isinstance(raw, (list, tuple)):
        if len(raw) == 2:
            field_name, value = raw
        elif len(raw) == 3 and str(raw[1]).lower() in ("=", "==", "eq", "equals"):
            field_name, _operator, value = raw
        else:
            raise InputError("array literal must be [field, value]", path=path)
        if field_name not in case.field_by_name:
            raise InputError(f"constraint references unknown field {field_name!r}", path=path)
        return case.state_predicate(field_name, value)

    if isinstance(raw, dict):
        field_name = _first(raw, ["field", "name", "field_name"], None)
        if field_name not in case.field_by_name:
            raise InputError(f"constraint references unknown field {field_name!r}", path=path)
        if raw.get("provided") is True:
            return case.provided_predicate(field_name)
        if (
            "provided" in raw
            and raw.get("provided") is False
            and "value" not in raw
            and "equals" not in raw
        ):
            return case.manager.not_(case.provided_predicate(field_name))
        value = _first(raw, ["value", "equals", "is"], None)
        return case.state_predicate(field_name, value)
    raise InputError("literal must be an object or [field, value] array", path=path)


def _node_ref(value: Any, path: str) -> str:
    if isinstance(value, bool):
        raise InputError("node reference cannot be a boolean", path=path)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    if isinstance(value, str) and value:
        return value
    raise InputError(f"invalid node reference {value!r}", path=path)


def _parse_budget(value: Any, path: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        # Accept integer-valued floats? JSON budgets should be integers.
        if isinstance(value, float) and value.is_integer():
            value = int(value)
        else:
            raise InputError("budget must be a non-negative integer", path=path)
    if value < 0:
        raise InputError("budget must be non-negative", path=path)
    return value


def _as_dict(value: Any, path: str) -> Dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise InputError("expected an object", path=path)
    return value


def _as_str_list(value: Any, path: str | None = None) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if not isinstance(value, (list, tuple)):
        raise InputError("expected an array of strings", path=path)
    result = []
    for item in value:
        if not isinstance(item, str):
            raise InputError("expected array items to be strings", path=path)
        result.append(item)
    return result


def _first(mapping: Mapping[str, Any], keys: Sequence[str], default: Any = None) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return default


def _first_non_none(*values: Any) -> Any:
    for value in values:
        if value is not None:
            return value
    return None
