"""Minimal ordered reduced binary decision diagram used by guardmerge.

The implementation is intentionally standard-library only.  Variable numbers are
ordered: all encoded input bits first (most significant bit first for each
field), followed by one symbolic variable per verification bit.
"""

from __future__ import annotations

from typing import Dict, List, Tuple

# Terminal node ids.  0 is false and 1 is true.
FALSE = 0
TRUE = 1


class BDDManager:
    """An interning ROBDD manager with memoized ITE and quantification."""

    def __init__(self) -> None:
        self.node_var: List[int] = [-1, 10**18]
        self.node_low: List[int] = [FALSE, TRUE]
        self.node_high: List[int] = [FALSE, TRUE]
        self._unique: Dict[Tuple[int, int, int], int] = {}
        self._ite_cache: Dict[Tuple[int, int, int], int] = {}
        self._not_cache: Dict[int, int] = {}
        self._exists_cache: Dict[Tuple[int, int], int] = {}
        self.var_count = 0

    def new_variables(self, count: int) -> range:
        start = self.var_count
        self.var_count += count
        return range(start, self.var_count)

    def var_node(self, variable: int) -> int:
        return self.mk(variable, FALSE, TRUE)

    def mk(self, variable: int, low: int, high: int) -> int:
        if low == high:
            return low
        key = (variable, low, high)
        existing = self._unique.get(key)
        if existing is not None:
            return existing
        node_id = len(self.node_var)
        self._unique[key] = node_id
        self.node_var.append(variable)
        self.node_low.append(low)
        self.node_high.append(high)
        return node_id

    def top(self, node: int) -> int:
        if node in (FALSE, TRUE):
            return 10**18
        return self.node_var[node]

    def cofactor(self, node: int, variable: int, value: int) -> int:
        if node in (FALSE, TRUE) or self.node_var[node] != variable:
            return node
        return self.node_low[node] if value == 0 else self.node_high[node]

    def not_(self, f: int) -> int:
        if f == FALSE:
            return TRUE
        if f == TRUE:
            return FALSE
        cached = self._not_cache.get(f)
        if cached is not None:
            return cached
        variable = self.node_var[f]
        result = self.mk(
            variable,
            self.not_(self.node_low[f]),
            self.not_(self.node_high[f]),
        )
        self._not_cache[f] = result
        return result

    def and_(self, a: int, b: int) -> int:
        return self.ite(a, b, FALSE)

    def or_(self, a: int, b: int) -> int:
        return self.ite(a, TRUE, b)

    def implies(self, a: int, b: int) -> int:
        return self.ite(a, b, TRUE)

    def and_all(self, nodes) -> int:
        result = TRUE
        for node in nodes:
            result = self.and_(result, node)
            if result == FALSE:
                break
        return result

    def or_all(self, nodes) -> int:
        result = FALSE
        for node in nodes:
            result = self.or_(result, node)
        return result

    def ite(self, f: int, g: int, h: int) -> int:
        """If f then g else h."""
        # Terminal/simplification rules.
        if f == TRUE:
            return g
        if f == FALSE:
            return h
        if g == h:
            return g
        if g == TRUE and h == FALSE:
            return f

        key = (f, g, h)
        cached = self._ite_cache.get(key)
        if cached is not None:
            return cached

        variable = min(self.top(f), self.top(g), self.top(h))
        f0 = self.cofactor(f, variable, 0)
        g0 = self.cofactor(g, variable, 0)
        h0 = self.cofactor(h, variable, 0)
        f1 = self.cofactor(f, variable, 1)
        g1 = self.cofactor(g, variable, 1)
        h1 = self.cofactor(h, variable, 1)

        low = self.ite(f0, g0, h0)
        high = self.ite(f1, g1, h1)
        result = self.mk(variable, low, high)
        self._ite_cache[key] = result
        return result

    def exists(self, variable: int, node: int) -> int:
        """Existentially quantify one variable."""
        if node in (FALSE, TRUE):
            return node
        top = self.node_var[node]
        if top > variable:
            # node does not mention variable because all later vars have larger ids.
            return node
        cache_key = (variable, node)
        cached = self._exists_cache.get(cache_key)
        if cached is not None:
            return cached

        if top == variable:
            result = self.or_(self.node_low[node], self.node_high[node])
        else:  # top < variable: quantify recursively in children.
            low = self.exists(variable, self.node_low[node])
            high = self.exists(variable, self.node_high[node])
            result = self.mk(top, low, high)
        self._exists_cache[cache_key] = result
        return result

    def exists_all(self, variables, node: int) -> int:
        result = node
        # Reverse quantification tends to preserve the ordered structure.
        for variable in sorted(variables, reverse=True):
            result = self.exists(variable, result)
        return result

    def lex_min_bits(self, node: int, input_var_count: int) -> List[int] | None:
        """Return the lexicographically smallest input-bit assignment.

        Bit zero is tried before bit one at every encoded bit variable.  The
        caller is responsible for intersecting with the finite-domain predicate.
        Remaining symbolic verification variables do not affect the returned
        input bits as long as the resulting BDD node is non-false.
        """
        if node == FALSE:
            return None

        bits = [0] * input_var_count
        current = node
        for variable in range(input_var_count):
            if current == TRUE or self.top(current) > variable:
                bits[variable] = 0
                continue

            # The BDD is ordered, so top(current) == variable here.
            low = self.node_low[current]
            if low != FALSE:
                bits[variable] = 0
                current = low
            else:
                high = self.node_high[current]
                if high == FALSE:  # Defensive; interned BDDs should not hit this.
                    return None
                bits[variable] = 1
                current = high
        return bits
