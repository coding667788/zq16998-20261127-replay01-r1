"""Unittest suite with an independent concrete interpreter and exhaustive checks.

These tests deliberately enumerate every state for graphs with fewer than six
fields.  They cross-check:
  * the production concrete interpreter,
  * symbolic ROBDD outcome functions,
  * an independently written reference interpreter,
  * lexicographic witness selection and query reuse.
"""

from __future__ import annotations

import io
import itertools
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, Dict, List, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from guardmerge.analyzer import witness_assignment  # noqa: E402
from guardmerge.cli import main as cli_main  # noqa: E402
from guardmerge.interpreter import interpret  # noqa: E402
from guardmerge.loader import parse_case  # noqa: E402
from guardmerge.verifier import VerificationEngine  # noqa: E402


def join_bit_graph(program_name: str, *, bad_candidate: bool = False) -> Dict[str, Any]:
    """Two branches verify different fields and converge at one node."""
    allow_f1 = "allow_f1_bad" if bad_candidate else "allow_f1"
    nodes: List[Dict[str, Any]] = [
        {
            "id": "start",
            "kind": "eq",
            "field": "choice",
            "value": "x",
            "then": "verify_f1",
            "else": "verify_f2",
        },
        {
            "id": "verify_f1",
            "kind": "verify",
            "field": "f1",
            "accept": ["p1"],
            "on_success": "join_node",
            "on_failure": "fail_f1",
        },
        {
            "id": "verify_f2",
            "kind": "verify",
            "field": "f2",
            "accept": ["p2"],
            "on_success": "join_node",
            "on_failure": "fail_f2",
        },
        {
            # This node is the convergence point.  Inputs reach it with either
            # bit f1 or bit f2 set, never with the same symbolic mask.
            "id": "join_node",
            "kind": "verified",
            "field": "f1",
            "then": "allow_f1",
            "else": "check_f2",
        },
        {
            "id": "check_f2",
            "kind": "verified",
            "field": "f2",
            "then": "allow_f2",
            "else": "deny_none",
        },
        {
            "id": "allow_f1",
            "kind": "result",
            "decision": "allow",
            "approvals": ["approval-f1"],
        },
        {
            "id": "allow_f2",
            "kind": "result",
            "decision": "allow",
            "approvals": ["approval-f2"],
        },
        {"id": "deny_none", "kind": "result", "decision": "deny", "approvals": []},
        {
            "id": "fail_f1",
            "kind": "result",
            "decision": "deny",
            "approvals": ["verify-f1-failed"],
        },
        {
            "id": "fail_f2",
            "kind": "result",
            "decision": "deny",
            "approvals": ["verify-f2-failed"],
        },
    ]
    if bad_candidate:
        for node in nodes:
            if node["id"] == "join_node":
                # Candidate incorrectly grants an approval at the join without
                # requiring f1; it still proceeds to f2 on the false edge.
                node["else"] = "bad_allow"
        nodes.append(
            {
                "id": "bad_allow",
                "kind": "result",
                "decision": "allow",
                "approvals": ["candidate-shortcut"],
            }
        )
    return {"entry": "start", "nodes": nodes}


def make_join_request(*, bad_candidate: bool = False) -> Dict[str, Any]:
    return {
        "schema": "guardmerge/1.0",
        "fields": [
            {"name": "choice", "values": ["x", "y"]},
            {"name": "f1", "values": ["p1"]},
            {"name": "f2", "values": ["p2"]},
        ],
        "budget": 5,
        "manifest": {
            "required_verified": ["f1", "f2"],
            "required_approvals": ["approval-f1", "approval-f2"],
        },
        "programs": {
            "old": join_bit_graph("old"),
            "candidate": join_bit_graph("candidate", bad_candidate=bad_candidate),
        },
        "queries": [{"id": "all", "fixed": {}}],
    }


def all_assignments(case) -> List[Dict[str, Any]]:
    result = []
    states = [list(spec.states) for spec in case.fields]
    for values in itertools.product(*states):
        result.append({spec.name: value for spec, value in zip(case.fields, values)})
    return result


def reference_interpreter(case, program, assignment: Dict[str, Any], budget: int):
    """A deliberately small independent implementation of the prose semantics."""
    verified = set()
    step = 0
    node_id = program.entry
    while True:
        step += 1
        node = program.nodes[node_id]

        # Entering/accessing a node (including a leaf) spends the step.
        if step > budget:
            return "deny", 0, step, True, frozenset(verified)

        if node.kind == "result":
            mask = 0
            for approval in node.approvals:
                mask |= 1 << case.approval_index[approval]
            return node.decision, mask, step, False, frozenset(verified)

        if node.kind == "eq":
            taken_true = assignment.get(node.field_name) == node.expected_value
        elif node.kind == "verified":
            taken_true = case.field_by_name[node.field_name].name in verified
        elif node.kind == "verify":
            value = assignment.get(node.field_name)
            taken_true = value is not None and value in set(node.pass_values)
            if taken_true:
                verified.add(node.field_name)
        else:
            raise AssertionError(node.kind)

        node_id = node.true_target if taken_true else node.false_target


def evaluate_input_bdd(case, bdd: int, assignment: Dict[str, Any]) -> bool:
    manager = case.manager
    bit_values: Dict[int, int] = {}
    input_variables = set()
    for spec in case.fields:
        index = spec.state_index[assignment[spec.name]]
        for variable, bit in spec.bit_variables:
            input_variables.add(variable)
            bit_values[variable] = (index >> bit) & 1

    node = bdd
    while node not in (0, 1):
        variable = manager.node_var[node]
        if variable not in input_variables:
            raise AssertionError(f"observable BDD contains non-input variable {variable}")
        node = manager.node_high[node] if bit_values[variable] else manager.node_low[node]
    return node == 1


class ExhaustiveInterpreterTests(unittest.TestCase):
    def assert_case_matches_reference(self, case, budgets=range(0, 8)):
        engine = VerificationEngine.create(case)
        assignments = all_assignments(case)
        for analysis in (engine.old_analysis, engine.candidate_analysis):
            for budget in budgets:
                observables = analysis.observable_functions(budget)
                for assignment in assignments:
                    ref_decision, ref_mask, _, _, _ = reference_interpreter(
                        case, analysis.program, assignment, budget
                    )
                    production = interpret(case, analysis.program, assignment, budget)
                    self.assertEqual(production.decision, ref_decision)
                    self.assertEqual(production.approval_mask, ref_mask)

                    matching = [
                        key
                        for key, bdd in observables.items()
                        if bdd != 0 and evaluate_input_bdd(case, bdd, assignment)
                    ]
                    self.assertEqual(
                        matching,
                        [(ref_decision, ref_mask)],
                        msg=(analysis.program.name, budget, assignment, matching),
                    )
        return engine

    def test_symbolic_matches_independent_interpreter_for_every_input_and_budget(self):
        request = make_join_request()
        case = parse_case(request)
        self.assertLess(len(case.fields), 6)
        self.assertEqual(len(all_assignments(case)), 3 * 2 * 2)
        self.assert_case_matches_reference(case)

    def test_exhaustive_five_field_domain(self):
        request = make_join_request()
        request["fields"].extend(
            [
                {"name": "extra3", "values": ["e1", "e2"]},
                {"name": "extra4", "values": ["e1", "e2"]},
            ]
        )
        case = parse_case(request)
        self.assertEqual(len(case.fields), 5)
        self.assertEqual(len(all_assignments(case)), 3 * 2 * 2 * 3 * 3)
        self.assert_case_matches_reference(case, budgets=range(0, 7))

    def test_join_masks_failure_branches_and_budget_boundaries(self):
        case = parse_case(make_join_request())
        old = case.old

        cases = [
            # choice=x sets f1 at verify_f1; join takes true and reaches allow at step 4.
            ({"choice": "x", "f1": "p1", "f2": None}, 4, "allow", ("approval-f1",), False),
            ({"choice": "x", "f1": "p1", "f2": None}, 3, "deny", (), True),
            # Explicit verification failure branch.
            ({"choice": "x", "f1": None, "f2": None}, 3, "deny", ("verify-f1-failed",), False),
            # Other branch sets f2; join sees f1=false and check_f2 succeeds.
            ({"choice": "y", "f1": None, "f2": "p2"}, 5, "allow", ("approval-f2",), False),
            # Boundary: check_f2 is step 4, leaf allow_f2 is step 5.
            ({"choice": "y", "f1": None, "f2": "p2"}, 4, "deny", (), True),
            ({"choice": "y", "f1": None, "f2": None}, 3, "deny", ("verify-f2-failed",), False),
        ]
        for assignment, budget, decision, approvals, timed_out in cases:
            with self.subTest(assignment=assignment, budget=budget):
                result = interpret(case, old, assignment, budget)
                self.assertEqual(result.decision, decision)
                self.assertEqual(result.budget_exceeded, timed_out)
                self.assertEqual(
                    set(case.approval_names_for_mask(result.approval_mask)), set(approvals)
                )
                ref = reference_interpreter(case, old, assignment, budget)
                self.assertEqual((result.decision, result.approval_mask), ref[:2])

        # The convergence node really observes different verification bits.
        x_trace = interpret(case, old, {"choice": "x", "f1": "p1", "f2": None}, 5).trace
        y_trace = interpret(case, old, {"choice": "y", "f1": None, "f2": "p2"}, 5).trace
        join_x = next(t for t in x_trace if t["node"] == "join_node")
        join_y = next(t for t in y_trace if t["node"] == "join_node")
        self.assertEqual(join_x["verified_bits_before"], ["f1"])
        self.assertEqual(join_y["verified_bits_before"], ["f2"])
        # The y path sets f2 before reaching the same join node.
        verify_y = next(t for t in y_trace if t["node"] == "verify_f2")
        self.assertEqual(verify_y["verified_bits_after"], ["f2"])

    def test_bad_candidate_witness_is_lexicographically_first_and_reproducible(self):
        request = make_join_request(bad_candidate=True)
        case = parse_case(request)
        engine = VerificationEngine.create(case)
        report = engine.run()
        query_report = report["queries"][0]

        # Independent exhaustive search for the first mismatch under declared order.
        first_mismatch = None
        first_missing_v = None
        required_v = case.verified_mask(["f1", "f2"])
        for assignment in all_assignments(case):
            old_ref = reference_interpreter(case, case.old, assignment, case.budget)
            cand_ref = reference_interpreter(case, case.candidate, assignment, case.budget)
            if first_mismatch is None and old_ref[:2] != cand_ref[:2]:
                first_mismatch = assignment
            if first_missing_v is None and cand_ref[0] == "allow":
                if (cand_ref[1] is not None) and (required_v & ~_mask_from_verified(cand_ref[4], case)):
                    first_missing_v = assignment
            if first_mismatch and first_missing_v:
                break

        ew = query_report["checks"]["equivalence"]["witness"]
        vw = query_report["checks"]["required_verification"]["witness"]
        self.assertEqual(ew["input"], first_mismatch)
        self.assertEqual(vw["input"], first_missing_v)
        self.assertFalse(query_report["checks"]["equivalence"]["ok"])
        self.assertFalse(query_report["checks"]["required_verification"]["ok"])
        self.assertIn("f1", vw["missing_verified"])
        self.assertNotIn("f2", vw["missing_verified"])
        self.assertEqual(vw["candidate_verified"], ["f2"])
        self.assertEqual(len(ew["old_trace"]), ew["old_result"]["steps_consumed_or_first_over_budget_step"])


def _mask_from_verified(verified, case) -> int:
    mask = 0
    for name in verified:
        mask |= 1 << case.field_index(name)
    return mask


class WitnessAndConstraintTests(unittest.TestCase):
    def simple_missing_verify_request(self) -> Dict[str, Any]:
        return {
            "fields": [
                {"name": "a", "values": ["x", "y"]},
                {"name": "m", "values": ["p"]},
            ],
            "budget": 4,
            "manifest": {"required_verified": ["m"], "required_approvals": ["security"]},
            "programs": {
                "old": {
                    "entry": "a_check",
                    "nodes": [
                        {"id": "a_check", "kind": "eq", "field": "a", "value": "x",
                         "then": "m_check", "else": "deny"},
                        {"id": "m_check", "kind": "verified", "field": "m",
                         "then": "allow", "else": "deny"},
                        {"id": "allow", "kind": "result", "decision": "allow",
                         "approvals": ["security"]},
                        {"id": "deny", "kind": "result", "decision": "deny"},
                    ],
                },
                "candidate": {
                    "entry": "a_check",
                    "nodes": [
                        {"id": "a_check", "kind": "eq", "field": "a", "value": "x",
                         "then": "allow", "else": "deny"},
                        {"id": "allow", "kind": "result", "decision": "allow",
                         "approvals": ["security"]},
                        {"id": "deny", "kind": "result", "decision": "deny"},
                    ],
                },
            },
            "queries": [
                {"id": "default", "fixed": {}},
                {"id": "x-only", "fixed": {"a": "x"}},
                {"id": "y-only", "fixed": {"a": "y"}},
            ],
        }

    def test_lex_min_and_query_fixed_fields(self):
        case = parse_case(self.simple_missing_verify_request())
        engine = VerificationEngine.create(case)
        report = engine.run()
        by_id = {q["id"]: q for q in report["queries"]}

        witness = by_id["default"]["checks"]["equivalence"]["witness"]["input"]
        self.assertEqual(witness, {"a": "x", "m": None})

        x_witness = by_id["x-only"]["checks"]["equivalence"]["witness"]["input"]
        self.assertEqual(x_witness, {"a": "x", "m": None})

        self.assertTrue(by_id["y-only"]["checks"]["equivalence"]["ok"])
        self.assertIsNone(by_id["y-only"]["checks"]["equivalence"]["witness"])

    def test_query_order_and_repetition_do_not_change_results(self):
        request = self.simple_missing_verify_request()
        case = parse_case(request)
        engine = VerificationEngine.create(case)
        q_default, q_x, q_y = case.queries

        first = json.dumps(engine.run_query(q_x), sort_keys=True)
        second = json.dumps(engine.run_query(q_default), sort_keys=True)
        third = json.dumps(engine.run_query(q_x), sort_keys=True)
        fourth = json.dumps(engine.run_query(q_y), sort_keys=True)
        fifth = json.dumps(engine.run_query(q_x), sort_keys=True)

        self.assertEqual(first, third)
        self.assertEqual(first, fifth)
        self.assertNotEqual(first, second)
        self.assertTrue(json.loads(fourth)["checks"]["equivalence"]["ok"])

        reversed_case = parse_case({**request, "queries": list(reversed(request["queries"]))})
        reversed_engine = VerificationEngine.create(reversed_case)
        reversed_report = reversed_engine.run()
        self.assertEqual([q["id"] for q in reversed_report["queries"]], ["y-only", "x-only", "default"])

    def test_constraints_are_independently_evaluated_over_all_states(self):
        request = {
            "fields": [
                {"name": "a", "values": ["x", "y"]},
                {"name": "b", "values": ["p", "q"]},
            ],
            "constraints": [
                {"kind": "implies", "if": {"field": "a", "value": "x"},
                 "then": {"field": "b", "value": "q"}},
                {"kind": "mutex", "a": {"field": "a", "value": "y"},
                 "b": {"field": "b", "value": "p"}},
            ],
            "programs": {
                "old": {"entry": "l", "nodes": [{"id": "l", "kind": "result", "decision": "deny"}]},
                "candidate": {"entry": "l", "nodes": [{"id": "l", "kind": "result", "decision": "deny"}]},
            },
        }
        case = parse_case(request)
        for assignment in all_assignments(case):
            a, b = assignment["a"], assignment["b"]
            expected_legal = not (a == "x" and b != "q") and not (a == "y" and b == "p")
            self.assertEqual(evaluate_input_bdd(case, case.legal_bdd, assignment), expected_legal)

        witness = witness_assignment(case, case.legal_bdd)
        # Absent states are first; all-absent satisfies both constraints.
        self.assertEqual(witness, {"a": None, "b": None})


class InputValidationAndCliTests(unittest.TestCase):
    def base_request(self) -> Dict[str, Any]:
        return {
            "fields": [{"name": "f", "values": ["x"]}],
            "programs": {
                "old": {
                    "entry": "n",
                    "nodes": [
                        {"id": "n", "kind": "eq", "field": "f", "value": "x",
                         "then": "a", "else": "d"},
                        {"id": "a", "kind": "result", "decision": "allow"},
                        {"id": "d", "kind": "result", "decision": "deny"},
                    ],
                },
                "candidate": {
                    "entry": "n",
                    "nodes": [
                        {"id": "n", "kind": "result", "decision": "deny"},
                    ],
                },
            },
        }

    def assert_input_error(self, request: Dict[str, Any]):
        from guardmerge.errors import InputError

        with self.assertRaises(InputError):
            parse_case(request)

    def test_cycle_missing_field_and_undeclared_branch_are_input_errors(self):
        req = self.base_request()
        req["programs"]["old"]["nodes"] = [
            {"id": "a", "kind": "eq", "field": "f", "value": "x", "then": "b", "else": "d"},
            {"id": "b", "kind": "eq", "field": "f", "value": "x", "then": "a", "else": "d"},
            {"id": "d", "kind": "result", "decision": "deny"},
        ]
        req["programs"]["old"]["entry"] = "a"
        self.assert_input_error(req)

        req = self.base_request()
        req["programs"]["old"]["nodes"][0]["field"] = "missing"
        self.assert_input_error(req)

        req = self.base_request()
        req["programs"]["old"]["nodes"][0]["then"] = "not-declared"
        self.assert_input_error(req)

    def test_json_cli_completed_and_input_error(self):
        sample = ROOT / "samples" / "approval_case.json"
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = cli_main([str(sample)])
        self.assertEqual(code, 0)
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["status"], "completed")
        self.assertFalse(report["ok"])
        self.assertFalse(report["analysis"]["assignments_enumerated"])

        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.json"
            bad.write_text(json.dumps({"fields": [], "programs": {}}), encoding="utf-8")
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                code = cli_main([str(bad)])
            self.assertEqual(code, 2)
            error_report = json.loads(stdout.getvalue())
            self.assertEqual(error_report["status"], "input_error")
            self.assertTrue(error_report["error"]["code"])

    def test_sample_file_exists_and_covers_required_features(self):
        sample = ROOT / "samples" / "approval_case.json"
        request = json.loads(sample.read_text(encoding="utf-8"))
        case = parse_case(request)
        report = VerificationEngine.create(case).run()
        self.assertEqual(report["schema"], "guardmerge/1.0")
        query_ids = {q["id"] for q in report["queries"]}
        self.assertIn("budget-exact-boundary", query_ids)
        self.assertIn("budget-one-step-short", query_ids)


if __name__ == "__main__":
    unittest.main(verbosity=2)
