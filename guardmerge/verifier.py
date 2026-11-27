"""Build deterministic JSON reports from reusable symbolic analyses."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping

from .analyzer import (
    AnalyzedProgram,
    analyze_program,
    mismatch_function,
    witness_assignment,
)
from .errors import InternalAnalysisError
from .interpreter import ExecutionResult, interpret
from .model import Case, Query


@dataclass
class VerificationEngine:
    """Analyze both base programs once and answer any number of queries."""

    case: Case
    old_analysis: AnalyzedProgram
    candidate_analysis: AnalyzedProgram
    _difference_cache: Dict[int, int] = field(default_factory=dict, repr=False)

    @classmethod
    def create(cls, case: Case) -> "VerificationEngine":
        return cls(
            case=case,
            old_analysis=analyze_program(case, case.old),
            candidate_analysis=analyze_program(case, case.candidate),
        )

    def _difference_function(self, budget: int) -> int:
        """Budget-specific old/candidate difference, independent of query fixes."""
        cached = self._difference_cache.get(budget)
        if cached is not None:
            return cached
        difference = mismatch_function(
            self.case,
            self.old_analysis,
            self.candidate_analysis,
            budget,
            1,  # TRUE: query constraints are intersected by the caller.
        )
        self._difference_cache[budget] = difference
        return difference

    def run(self) -> Dict[str, Any]:
        query_reports: List[Dict[str, Any]] = []
        effective_queries = list(self.case.queries)
        if not effective_queries:
            effective_queries = [
                Query(
                    id="default",
                    fixed={},
                    budget=None,
                    required_verified=self.case.required_verified,
                    required_approvals=self.case.required_approvals,
                )
            ]

        totals = {
            "queries": len(effective_queries),
            "unsatisfiable_queries": 0,
            "equivalence_failures": 0,
            "missing_verification_failures": 0,
            "missing_approval_failures": 0,
        }
        all_ok = True

        for query in effective_queries:
            report = self.run_query(query)
            query_reports.append(report)
            if not report["legal_input_exists"]:
                totals["unsatisfiable_queries"] += 1
            if not report["checks"]["equivalence"]["ok"]:
                totals["equivalence_failures"] += 1
                all_ok = False
            if not report["checks"]["required_verification"]["ok"]:
                totals["missing_verification_failures"] += 1
                all_ok = False
            if not report["checks"]["required_approval"]["ok"]:
                totals["missing_approval_failures"] += 1
                all_ok = False
            if not report["ok"]:
                all_ok = False

        return {
            "schema": "guardmerge/1.0",
            "status": "completed",
            "ok": all_ok,
            "mode": "symbolic-full-bdd" if self.case.mode in ("full", "symbolic", "bdd") else self.case.mode,
            "analysis": {
                "method": "ordered-robdb-symbolic-execution",
                "assignments_enumerated": False,
                "field_order": [spec.name for spec in self.case.fields],
                "state_order": {
                    spec.name: [None if state is None else state for state in spec.states]
                    for spec in self.case.fields
                },
                "fields": len(self.case.fields),
                "old_nodes": len(self.case.old.nodes),
                "candidate_nodes": len(self.case.candidate.nodes),
                "approval_bits": list(self.case.approval_names),
            },
            "summary": totals,
            "queries": query_reports,
        }

    def run_query(self, query: Query) -> Dict[str, Any]:
        case = self.case
        budget = query.budget if query.budget is not None else case.budget
        fixed_bdd = case.fixed_predicate(query.fixed, path=f"$.queries.{query.id}.fixed")
        condition = case.manager.and_(case.legal_bdd, fixed_bdd)
        satisfiable = condition != 0

        required_verified_names = tuple(dict.fromkeys((*case.required_verified, *query.required_verified)))
        required_approval_names = tuple(dict.fromkeys((*case.required_approvals, *query.required_approvals)))
        required_vmask = case.verified_mask(required_verified_names)
        required_amask = case.approval_mask(required_approval_names)

        checks: Dict[str, Any] = {}

        if not satisfiable:
            checks["equivalence"] = {
                "ok": True,
                "status": "no_legal_inputs",
                "detail": "fixed fields are inconsistent with the legal-input constraints",
                "witness": None,
            }
            checks["required_verification"] = {
                "ok": True,
                "status": "no_legal_inputs",
                "required_verified": list(required_verified_names),
                "witness": None,
            }
            checks["required_approval"] = {
                "ok": True,
                "status": "no_legal_inputs",
                "required_approvals": list(required_approval_names),
                "witness": None,
            }
            return {
                "id": query.id,
                "ok": True,
                "budget": budget,
                "fixed": _json_input(query.fixed),
                "legal_input_exists": False,
                "checks": checks,
            }

        # 1. Differential authorization/approval-bit equivalence.
        difference_bdd = self._difference_function(budget)
        mismatch_bdd = case.manager.and_(difference_bdd, condition)
        equivalence_ok = mismatch_bdd == 0
        equivalence_witness = None
        if not equivalence_ok:
            assignment = witness_assignment(case, mismatch_bdd)
            equivalence_witness = self._differential_witness(assignment, budget)
        checks["equivalence"] = {
            "ok": equivalence_ok,
            "status": "pass" if equivalence_ok else "mismatch",
            "witness": equivalence_witness,
        }

        # 2. Independent candidate check for allows missing required verify bits.
        missing_v_bdd = self.candidate_analysis.missing_verification_function(
            budget, required_vmask
        )
        missing_v_bdd = case.manager.and_(missing_v_bdd, condition)
        verification_ok = missing_v_bdd == 0
        verification_witness = None
        if not verification_ok:
            assignment = witness_assignment(case, missing_v_bdd)
            verification_witness = self._safety_witness(
                assignment,
                budget,
                required_verified_names,
                required_vmask,
                kind="verification",
            )
        checks["required_verification"] = {
            "ok": verification_ok,
            "status": "pass" if verification_ok else "missing_required_verification",
            "required_verified": list(required_verified_names),
            "witness": verification_witness,
        }

        # 3. Manifest approval bits are output bits, but check them independently too.
        missing_a_bdd = self.candidate_analysis.missing_approval_function(budget, required_amask)
        missing_a_bdd = case.manager.and_(missing_a_bdd, condition)
        approval_ok = missing_a_bdd == 0
        approval_witness = None
        if not approval_ok:
            assignment = witness_assignment(case, missing_a_bdd)
            approval_witness = self._safety_witness(
                assignment,
                budget,
                required_approval_names,
                required_amask,
                kind="approval",
            )
        checks["required_approval"] = {
            "ok": approval_ok,
            "status": "pass" if approval_ok else "missing_required_approval",
            "required_approvals": list(required_approval_names),
            "witness": approval_witness,
        }

        return {
            "id": query.id,
            "ok": equivalence_ok and verification_ok and approval_ok,
            "budget": budget,
            "fixed": _json_input(query.fixed),
            "legal_input_exists": True,
            "checks": checks,
        }

    def _differential_witness(self, assignment: Mapping[str, Any] | None, budget: int) -> Dict[str, Any]:
        if assignment is None:  # pragma: no cover - BDD zero is checked by caller.
            raise InternalAnalysisError("failed to extract a differential witness")
        old_result = interpret(self.case, self.case.old, assignment, budget)
        candidate_result = interpret(self.case, self.case.candidate, assignment, budget)
        return {
            "lexicographically_minimal": True,
            "input": _json_input(assignment),
            "old_result": self._result_json(old_result),
            "candidate_result": self._result_json(candidate_result),
            "old_trace": old_result.trace,
            "candidate_trace": candidate_result.trace,
        }

    def _safety_witness(
        self,
        assignment: Mapping[str, Any] | None,
        budget: int,
        required_names: tuple[str, ...],
        required_mask: int,
        *,
        kind: str,
    ) -> Dict[str, Any]:
        if assignment is None:  # pragma: no cover - BDD zero is checked by caller.
            raise InternalAnalysisError(f"failed to extract a {kind} witness")
        old_result = interpret(self.case, self.case.old, assignment, budget)
        candidate_result = interpret(self.case, self.case.candidate, assignment, budget)
        witness: Dict[str, Any] = {
            "lexicographically_minimal": True,
            "input": _json_input(assignment),
            "old_result": self._result_json(old_result),
            "candidate_result": self._result_json(candidate_result),
            "old_trace": old_result.trace,
            "candidate_trace": candidate_result.trace,
        }
        if kind == "verification":
            witness["missing_verified"] = [
                name
                for name in required_names
                if name not in self._verified_names(candidate_result)
            ]
            witness["candidate_verified"] = self._verified_names(candidate_result)
        else:
            witness["missing_approvals"] = [
                name
                for name in required_names
                if not (candidate_result.approval_mask & (1 << self.case.approval_index[name]))
            ]
        return witness

    def _result_json(self, result: ExecutionResult) -> Dict[str, Any]:
        return {
            "decision": result.decision,
            "approvals": list(self.case.approval_names_for_mask(result.approval_mask)),
            "steps_consumed_or_first_over_budget_step": result.steps,
            "budget_exceeded": result.budget_exceeded,
            "verified_bits": self._verified_names(result),
        }

    def _verified_names(self, result: ExecutionResult) -> List[str]:
        return [spec.name for i, spec in enumerate(self.case.fields) if result.verified_mask & (1 << i)]


def _json_input(assignment: Mapping[str, Any]) -> Dict[str, Any]:
    # None is JSON null and denotes the explicit unprovided state.
    return {str(key): value for key, value in assignment.items()}
