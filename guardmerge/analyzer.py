"""Symbolic, non-enumerating program analysis using ROBDDs."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Tuple

from .bdd import FALSE, TRUE
from .errors import InternalAnalysisError
from .model import Case, Program


ObservableKey = Tuple[str, int]
OutcomeKey = Tuple[str, int, int]


@dataclass
class AnalyzedProgram:
    case: Case
    program: Program
    outcome_states: Dict[OutcomeKey, int]
    reached_states: Dict[int, int]
    topological_order: Tuple[str, ...]
    _observable_cache: Dict[int, Dict[ObservableKey, int]] = field(default_factory=dict, repr=False)
    _missing_verification_cache: Dict[Tuple[int, int], int] = field(default_factory=dict, repr=False)
    _missing_approval_cache: Dict[Tuple[int, int], int] = field(default_factory=dict, repr=False)

    @property
    def verification_variables(self) -> List[int]:
        return [spec.verified_variable for spec in self.case.fields]

    def observable_functions(self, budget: int) -> Dict[ObservableKey, int]:
        """Return input-only BDDs for every (decision, approval-mask) result."""
        if budget in self._observable_cache:
            return self._observable_cache[budget]

        manager = self.case.manager
        result: Dict[ObservableKey, int] = defaultdict(lambda: FALSE)
        verifier_vars = self.verification_variables

        for (decision, approval_mask, used), state_bdd in self.outcome_states.items():
            if used > budget:
                continue
            input_bdd = manager.exists_all(verifier_vars, state_bdd)
            key = (decision, approval_mask)
            result[key] = manager.or_(result[key], input_bdd)

        timeout_state = self.reached_states.get(budget + 1, FALSE)
        timeout_bdd = manager.exists_all(verifier_vars, timeout_state)
        if timeout_bdd != FALSE:
            key = ("deny", 0)
            result[key] = manager.or_(result[key], timeout_bdd)

        frozen = dict(result)
        self._observable_cache[budget] = frozen
        return frozen

    def missing_verification_function(self, budget: int, required_mask: int) -> int:
        cache_key = (budget, required_mask)
        cached = self._missing_verification_cache.get(cache_key)
        if cached is not None:
            return cached
        manager = self.case.manager
        if required_mask == 0:
            self._missing_verification_cache[cache_key] = FALSE
            return FALSE

        all_required = TRUE
        for i, spec in enumerate(self.case.fields):
            if required_mask & (1 << i):
                all_required = manager.and_(all_required, manager.var_node(spec.verified_variable))
        lack = manager.not_(all_required)

        result = FALSE
        for (decision, _approval_mask, used), state_bdd in self.outcome_states.items():
            if decision != "allow" or used > budget:
                continue
            violating_state = manager.and_(state_bdd, lack)
            violating_input = manager.exists_all(self.verification_variables, violating_state)
            result = manager.or_(result, violating_input)
        self._missing_verification_cache[cache_key] = result
        return result

    def missing_approval_function(self, budget: int, required_mask: int) -> int:
        cache_key = (budget, required_mask)
        cached = self._missing_approval_cache.get(cache_key)
        if cached is not None:
            return cached
        if required_mask == 0:
            self._missing_approval_cache[cache_key] = FALSE
            return FALSE
        result = FALSE
        for (decision, approval_mask), bdd in self.observable_functions(budget).items():
            if decision == "allow" and (approval_mask & required_mask) != required_mask:
                result = self.case.manager.or_(result, bdd)
        self._missing_approval_cache[cache_key] = result
        return result


def analyze_program(case: Case, program: Program) -> AnalyzedProgram:
    manager = case.manager
    topo = _topological_order(program)

    domain = TRUE
    initial_verified = TRUE
    for spec in case.fields:
        field_domain = manager.or_all(
            [case.state_predicate(spec.name, state) for state in spec.states]
        )
        domain = manager.and_(domain, field_domain)
        initial_verified = manager.and_(
            initial_verified, manager.not_(manager.var_node(spec.verified_variable))
        )

    # states[node_id][used_steps] = symbolic state over input bits and v bits.
    states: Dict[str, Dict[int, int]] = {program.entry: {1: manager.and_(domain, initial_verified)}}
    outcome_states: Dict[OutcomeKey, int] = defaultdict(lambda: FALSE)
    reached_states: Dict[int, int] = defaultdict(lambda: FALSE)

    for node_id in topo:
        node_states = states.get(node_id)
        if not node_states:
            continue
        node = program.nodes[node_id]

        for used, state_bdd in list(node_states.items()):
            if state_bdd == FALSE:
                continue
            reached_states[used] = manager.or_(reached_states[used], state_bdd)

            if node.kind == "result":
                approval_mask = case.approval_mask(node.approvals)
                key = (node.decision or "deny", approval_mask, used)
                outcome_states[key] = manager.or_(outcome_states[key], state_bdd)
                continue

            if node.kind == "eq":
                predicate = case.state_predicate(node.field_name, node.expected_value)
                true_state = manager.and_(state_bdd, predicate)
                false_state = manager.and_(state_bdd, manager.not_(predicate))
                _add_state(manager, states, node.true_target, used + 1, true_state)
                _add_state(manager, states, node.false_target, used + 1, false_state)

            elif node.kind == "verified":
                spec = case.field_by_name[node.field_name]
                verified_bdd = manager.var_node(spec.verified_variable)
                true_state = manager.and_(state_bdd, verified_bdd)
                false_state = manager.and_(state_bdd, manager.not_(verified_bdd))
                _add_state(manager, states, node.true_target, used + 1, true_state)
                _add_state(manager, states, node.false_target, used + 1, false_state)

            elif node.kind == "verify":
                spec = case.field_by_name[node.field_name]
                pass_predicate = FALSE
                for value in node.pass_values:
                    pass_predicate = manager.or_(
                        pass_predicate, case.state_predicate(node.field_name, value)
                    )
                # Absence is not in pass_values and therefore always fails.
                passed_state = manager.and_(state_bdd, pass_predicate)
                failed_state = manager.and_(state_bdd, manager.not_(pass_predicate))

                passed_state = _set_verified_bit(manager, passed_state, spec.verified_variable)
                _add_state(manager, states, node.true_target, used + 1, passed_state)
                _add_state(manager, states, node.false_target, used + 1, failed_state)

            else:  # pragma: no cover
                raise InternalAnalysisError(f"unknown node kind {node.kind!r}")

    return AnalyzedProgram(
        case=case,
        program=program,
        outcome_states=dict(outcome_states),
        reached_states=dict(reached_states),
        topological_order=topo,
    )


def witness_assignment(case: Case, bdd: int) -> Dict[str, Any] | None:
    """Extract the lexicographically smallest complete assignment for bdd.

    The BDD variable order is allowed to prioritize sharing/locality, so witness
    extraction performs at most one conjunction per finite-domain value in the
    caller's declared field order.  It never enumerates complete assignments.
    The supplied BDD must already be projected to input variables.
    """
    if bdd == FALSE:
        return None

    manager = case.manager
    current = bdd
    assignment: Dict[str, Any] = {}
    for spec in case.fields:
        found = False
        chosen: Any = None
        for state in spec.states:
            predicate = case.state_predicate(spec.name, state)
            candidate = manager.and_(current, predicate)
            if candidate != FALSE:
                found = True
                chosen = state
                current = candidate
                break
        if not found:
            return None
        assignment[spec.name] = chosen
    return assignment


def mismatch_function(
    case: Case,
    old_analysis: AnalyzedProgram,
    candidate_analysis: AnalyzedProgram,
    budget: int,
    condition_bdd: int,
) -> int:
    old_obs = old_analysis.observable_functions(budget)
    new_obs = candidate_analysis.observable_functions(budget)
    keys = set(old_obs) | set(new_obs)

    same = FALSE
    for key in keys:
        old_bdd = old_obs.get(key, FALSE)
        new_bdd = new_obs.get(key, FALSE)
        same = case.manager.or_(same, case.manager.and_(old_bdd, new_bdd))
    return case.manager.and_(condition_bdd, case.manager.not_(same))


def _set_verified_bit(manager, state_bdd: int, variable: int) -> int:
    # Remove any old value of this state variable, then force it to true.
    without_old = manager.exists(variable, state_bdd)
    return manager.and_(without_old, manager.var_node(variable))


def _add_state(
    manager,
    states: Dict[str, Dict[int, int]],
    node_id: str | None,
    used: int,
    bdd: int,
) -> None:
    if node_id is None or bdd == FALSE:
        return
    bucket = states.setdefault(node_id, {})
    existing = bucket.get(used, FALSE)
    bucket[used] = manager.or_(existing, bdd)


def _topological_order(program: Program) -> Tuple[str, ...]:
    indegree = {node_id: 0 for node_id in program.nodes}
    successors: Dict[str, List[str]] = {node_id: [] for node_id in program.nodes}
    for node in program.nodes.values():
        if node.kind != "result":
            for target in (node.true_target, node.false_target):
                if target is not None:
                    successors[node.id].append(target)
                    indegree[target] += 1

    # Declaration order gives stable traces/analysis scheduling.
    ready = deque(node_id for node_id in program.nodes if indegree[node_id] == 0)
    order: List[str] = []
    while ready:
        node_id = ready.popleft()
        order.append(node_id)
        for target in successors[node_id]:
            indegree[target] -= 1
            if indegree[target] == 0:
                ready.append(target)

    if len(order) != len(program.nodes):
        # Loader validation normally reports this as an input error first.
        raise InternalAnalysisError(f"program {program.name!r} is not a DAG")
    return tuple(order)
