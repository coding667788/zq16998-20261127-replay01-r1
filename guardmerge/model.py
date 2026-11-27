"""Normalized request model for guardmerge."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Mapping, Tuple

from .bdd import BDDManager, FALSE, TRUE
from .errors import InputError


@dataclass(frozen=True)
class FieldSpec:
    name: str
    values: Tuple[Any, ...]
    states: Tuple[Any, ...]
    state_index: Mapping[Any, int]
    bit_variables: Tuple[Tuple[int, int], ...]  # (bdd variable, integer bit)
    verified_variable: int

    @property
    def bit_count(self) -> int:
        return len(self.bit_variables)


@dataclass(frozen=True)
class Node:
    id: str
    kind: str  # eq | verified | verify | result
    field_name: str | None = None
    expected_value: Any = None
    true_target: str | None = None
    false_target: str | None = None
    decision: str | None = None
    approvals: Tuple[str, ...] = ()
    pass_values: Tuple[Any, ...] = ()
    raw_kind: str = ""


@dataclass(frozen=True)
class Program:
    name: str
    entry: str
    nodes: Mapping[str, Node]


@dataclass(frozen=True)
class Query:
    id: str
    fixed: Mapping[str, Any]
    budget: int | None
    required_verified: Tuple[str, ...] = ()
    required_approvals: Tuple[str, ...] = ()


@dataclass
class Case:
    fields: Tuple[FieldSpec, ...]
    field_by_name: Mapping[str, FieldSpec]
    manager: BDDManager
    legal_bdd: int
    approval_names: Tuple[str, ...]
    approval_index: Mapping[str, int]
    old: Program
    candidate: Program
    queries: Tuple[Query, ...]
    budget: int
    required_verified: Tuple[str, ...]
    required_approvals: Tuple[str, ...]
    mode: str = "full"
    options: Mapping[str, Any] = field(default_factory=dict)
    source_name: str = "<request>"
    _predicate_cache: Dict[tuple[str, Any], int] = field(default_factory=dict, repr=False)

    def field_index(self, name: str, path: str | None = None) -> int:
        for i, spec in enumerate(self.fields):
            if spec.name == name:
                return i
        raise InputError(f"unknown field {name!r}", path=path)

    def state_predicate(self, field_name: str, value: Any) -> int:
        cache_key = (field_name, value)
        cached = self._predicate_cache.get(cache_key)
        if cached is not None:
            return cached
        spec = self.field_by_name[field_name]
        if value not in spec.state_index:
            raise InputError(
                f"field {field_name!r} has no state {value!r}",
                details={"field": field_name, "value": value},
            )
        index = spec.state_index[value]
        manager = self.manager
        result = TRUE
        for variable, bit in spec.bit_variables:
            bit_value = (index >> bit) & 1
            bit_predicate = manager.var_node(variable)
            if bit_value == 0:
                bit_predicate = manager.not_(bit_predicate)
            result = manager.and_(result, bit_predicate)
        self._predicate_cache[cache_key] = result
        return result

    def provided_predicate(self, field_name: str) -> int:
        """Predicate that a field has one of its declared enum values."""
        spec = self.field_by_name[field_name]
        result = FALSE
        absent_index = spec.state_index[None]
        for state, index in spec.state_index.items():
            if index == absent_index or state is None:
                continue
            result = self.manager.or_(result, self.state_predicate(field_name, state))
        return result

    def fixed_predicate(self, fixed: Mapping[str, Any], path: str | None = None) -> int:
        predicate = 1
        for name, value in fixed.items():
            if name not in self.field_by_name:
                raise InputError(f"query fixes unknown field {name!r}", path=path)
            predicate = self.manager.and_(predicate, self.state_predicate(name, value))
        return predicate

    def approval_mask(self, names) -> int:
        mask = 0
        for name in names or ():
            if name not in self.approval_index:
                raise InputError(f"unknown approval bit {name!r}")
            mask |= 1 << self.approval_index[name]
        return mask

    def approval_names_for_mask(self, mask: int) -> Tuple[str, ...]:
        return tuple(name for i, name in enumerate(self.approval_names) if mask & (1 << i))

    def verified_mask(self, names) -> int:
        mask = 0
        for name in names or ():
            mask |= 1 << self.field_index(name)
        return mask

    def assignment_from_state_indices(self, indices: Mapping[str, int]) -> Dict[str, Any]:
        result: Dict[str, Any] = {}
        for spec in self.fields:
            index = indices[spec.name]
            result[spec.name] = spec.states[index]
        return result
