"""Concrete, trace-producing interpreter used to materialize witnesses."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Tuple

from .model import Case, Program


@dataclass
class ExecutionResult:
    decision: str
    approvals: Tuple[str, ...]
    approval_mask: int
    steps: int
    budget_exceeded: bool
    verified_mask: int
    trace: List[Dict[str, Any]]


def normalize_assignment(case: Case, assignment: Mapping[str, Any]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for spec in case.fields:
        value = assignment.get(spec.name, None)
        if value not in spec.state_index:
            from .errors import InputError

            raise InputError(f"invalid concrete value {value!r} for field {spec.name!r}")
        result[spec.name] = value
    return result


def interpret(
    case: Case,
    program: Program,
    assignment: Mapping[str, Any],
    budget: int,
) -> ExecutionResult:
    values = normalize_assignment(case, assignment)
    verified_mask = 0
    node_id = program.entry
    step = 0
    trace: List[Dict[str, Any]] = []

    while True:
        step += 1
        node = program.nodes[node_id]
        record: Dict[str, Any] = {
            "step": step,
            "node": node.id,
            "kind": node.raw_kind or node.kind,
        }

        if step > budget:
            record["within_budget"] = False
            record["budget_exceeded"] = True
            if node.kind == "result":
                record["declared_decision"] = node.decision
                record["declared_approvals"] = list(node.approvals)
            record["effective_decision"] = "deny"
            record["effective_approvals"] = []
            trace.append(record)
            return ExecutionResult(
                decision="deny",
                approvals=(),
                approval_mask=0,
                steps=step,
                budget_exceeded=True,
                verified_mask=verified_mask,
                trace=trace,
            )

        record["within_budget"] = True

        if node.kind == "result":
            approval_mask = case.approval_mask(node.approvals)
            record["decision"] = node.decision
            record["approvals"] = list(node.approvals)
            record["verified_bits"] = _verified_names(case, verified_mask)
            trace.append(record)
            return ExecutionResult(
                decision=node.decision or "deny",
                approvals=tuple(node.approvals),
                approval_mask=approval_mask,
                steps=step,
                budget_exceeded=False,
                verified_mask=verified_mask,
                trace=trace,
            )

        if node.kind == "eq":
            actual = values.get(node.field_name)
            matched = actual == node.expected_value
            record["field"] = node.field_name
            record["expected"] = node.expected_value
            record["actual"] = actual
            record["matched"] = matched
            if matched:
                record["branch"] = "true"
                record["port"] = "then"
                node_id = node.true_target
            else:
                record["branch"] = "false"
                record["port"] = "else"
                node_id = node.false_target

        elif node.kind == "verified":
            field_index = case.field_index(node.field_name)
            matched = bool(verified_mask & (1 << field_index))
            record["field"] = node.field_name
            record["verified"] = matched
            record["verified_bits_before"] = _verified_names(case, verified_mask)
            if matched:
                record["branch"] = "true"
                record["port"] = "then"
                node_id = node.true_target
            else:
                record["branch"] = "false"
                record["port"] = "else"
                node_id = node.false_target

        elif node.kind == "verify":
            actual = values.get(node.field_name)
            passes = actual is not None and actual in node.pass_values
            record["field"] = node.field_name
            record["actual"] = actual
            record["pass_values"] = list(node.pass_values)
            record["passed"] = passes
            record["verified_bits_before"] = _verified_names(case, verified_mask)
            if passes:
                field_index = case.field_index(node.field_name)
                verified_mask |= 1 << field_index
                record["verified_bit_set"] = node.field_name
                record["branch"] = "success"
                record["port"] = "on_success"
                node_id = node.true_target
            else:
                record["branch"] = "failure"
                record["port"] = "on_failure"
                node_id = node.false_target
            record["verified_bits_after"] = _verified_names(case, verified_mask)

        else:  # pragma: no cover - loader prevents unknown kinds
            from .errors import InternalAnalysisError

            raise InternalAnalysisError(f"unsupported normalized node kind {node.kind!r}")

        record["next"] = node_id
        trace.append(record)


def _verified_names(case: Case, mask: int) -> List[str]:
    return [spec.name for i, spec in enumerate(case.fields) if mask & (1 << i)]
