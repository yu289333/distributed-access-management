"""Compare policy trees as Boolean functions over leaf atoms.

The checker is deliberately structural: every leaf becomes one atom, and the
AND/OR/NOT tree becomes a Boolean function. Two trees are equivalent when their
functions are equal for every assignment of atoms. A reduced binary decision
diagram (ROBDD) gives a canonical form for a fixed atom order, so a unique
minimum tree is not required.

Leaves are matched by their normalized expression (provider, detail, JSON/raw/
CEL text). The checker does not reason about implications between different
leaves; those belong to a theory solver (SMT) and are reported as ``unknown``
when the two trees use different atom sets.
"""

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path

from .tree import validate_tree

DEFAULT_ATOM_LIMIT = 24
DEFAULT_NODE_LIMIT = 200_000
_INFINITY = 10 ** 9


class _TooLarge(Exception):
    """Raised when the BDD exceeds its node budget."""


def _canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def atom_key(node):
    """Return a hashable identity for a leaf, or None for a group.

    Decoded JSON and CEL take precedence. A raw fragment is used only when its
    ``condition_raw_type`` is not JSON, so a root's full source document is not
    mistaken for a leaf atom.
    """
    provider = node.get('provider')
    detail = node.get('provider_detail')
    expression = node.get('condition_json')
    if expression is not None:
        return (provider, detail, 'json', _canonical_json(expression))
    cel = node.get('condition_cel')
    if cel is not None:
        if (cel in ('true', 'false') and node.get('condition_json') is None
                and node.get('condition_raw') is None):
            return None
        return (provider, detail, 'cel', cel)
    raw = node.get('condition_raw')
    raw_type = node.get('condition_raw_type')
    if raw is not None and raw_type not in (None, 'json'):
        return (provider, detail, raw_type, raw)
    return None


def atom_label(key):
    provider, detail, kind, value = key
    return f'{provider or "unknown"}:{detail or "unknown"}:{kind}:{value}'


def _collect_atoms(node, atoms):
    key = atom_key(node)
    if key is not None:
        atoms.add(key)
    for child in node.get('children', []):
        _collect_atoms(child, atoms)


class _BDD:
    """A small reduced ordered BDD: nodes are (variable, low, high)."""

    def __init__(self, variable_count, max_nodes):
        self.variable_count = variable_count
        self.max_nodes = max_nodes
        self.nodes = [None, None]          # 0 = false, 1 = true
        self.var_of = [_INFINITY, _INFINITY]
        self.unique = {}
        self.neg_cache = {}
        self.apply_cache = {}

    def _node(self, variable, low, high):
        if low == high:
            return low
        key = (variable, low, high)
        node = self.unique.get(key)
        if node is not None:
            return node
        if len(self.nodes) >= self.max_nodes:
            raise _TooLarge(f'BDD exceeds {self.max_nodes} nodes')
        node = len(self.nodes)
        self.nodes.append(key)
        self.var_of.append(variable)
        self.unique[key] = node
        return node

    def atom(self, index):
        return self._node(index, 0, 1)

    def _children(self, node, variable):
        if self.var_of[node] == variable:
            _, low, high = self.nodes[node]
            return low, high
        return node, node

    def apply(self, operator, left, right):
        if operator not in ('and', 'or'):
            raise ValueError(f'Unsupported BDD operator: {operator}')
        if left > right:
            left, right = right, left
        cache_key = (operator, left, right)
        cached = self.apply_cache.get(cache_key)
        if cached is not None:
            return cached

        if operator == 'and':
            if left == 0 or right == 0:
                return 0
            if left == 1:
                return right
            if right == 1:
                return left
        else:
            if left == 1 or right == 1:
                return 1
            if left == 0:
                return right
            if right == 0:
                return left
        if left == right:
            return left

        variable = min(self.var_of[left], self.var_of[right])
        left_low, left_high = self._children(left, variable)
        right_low, right_high = self._children(right, variable)
        low = self.apply(operator, left_low, right_low)
        high = self.apply(operator, left_high, right_high)
        result = self._node(variable, low, high)
        self.apply_cache[cache_key] = result
        return result

    def negate(self, node):
        if node == 0:
            return 1
        if node == 1:
            return 0
        cached = self.neg_cache.get(node)
        if cached is not None:
            return cached
        variable, low, high = self.nodes[node]
        result = self._node(variable, self.negate(low), self.negate(high))
        self.neg_cache[node] = result
        return result

    def satisfying_assignment(self, node):
        """Return one assignment (variable -> bool) that makes ``node`` true."""
        if node == 0:
            return None
        if node == 1:
            return {}
        variable, low, high = self.nodes[node]
        assignment = self.satisfying_assignment(low)
        if assignment is not None:
            assignment[variable] = False
            return assignment
        assignment = self.satisfying_assignment(high)
        if assignment is not None:
            assignment[variable] = True
        return assignment

    @property
    def node_count(self):
        return len(self.nodes) - 2


def _tree_bdd(node, atom_index, bdd):
    operator = node['operator_onChildren']
    children = node.get('children', [])
    if not children:
        cel = node.get('condition_cel')
        if (node.get('condition_json') is None and node.get('condition_raw') is None
                and cel in ('true', 'false')):
            return 1 if cel == 'true' else 0
        key = atom_key(node)
        if key is None:
            if operator == 'ALLOW':
                return 0          # empty union
            if operator == 'DENY':
                return 1          # NOT(OR(empty))
            return 1 if operator == 'AND' else 0
        return bdd.atom(atom_index[key])

    values = [_tree_bdd(child, atom_index, bdd) for child in children]
    if operator == 'NOT':
        return bdd.negate(values[0])
    if operator in ('AND', 'ALLOW', 'OR', 'DENY'):
        union = operator in ('ALLOW', 'OR', 'DENY')
        result = 0 if union else 1
        for value in values:
            result = bdd.apply('or' if union else 'and', result, value)
        return bdd.negate(result) if operator == 'DENY' else result
    raise ValueError(f'Unsupported operator: {operator}')


@dataclass(frozen=True)
class Comparison:
    """Result of comparing two trees as Boolean functions over leaf atoms."""

    result: str                      # equivalent | a_subset_b | b_subset_a | different | unknown
    witness: dict[str, bool] | None = None
    reason: str | None = None
    atoms: tuple[str, ...] = ()


def compare(tree_a, tree_b, *, atom_limit=DEFAULT_ATOM_LIMIT,
            node_limit=DEFAULT_NODE_LIMIT):
    """Compare two trees without requiring a unique canonical tree.

    ``result`` is one of:

    * ``equivalent`` - the Boolean functions are equal;
    * ``a_subset_b`` / ``b_subset_a`` - one side implies the other;
    * ``different`` - both sides use the same atoms and a counterexample exists;
    * ``unknown`` - atom sets differ, or the BDD hit a budget.

    Leaves are treated as independent atoms; the checker does not prove
    implications between different leaf expressions.
    """
    if atom_limit < 1 or node_limit < 3:
        raise ValueError('atom_limit and node_limit must be positive')
    validate_tree(tree_a, check_source=False)
    validate_tree(tree_b, check_source=False)

    atoms_a, atoms_b = set(), set()
    _collect_atoms(tree_a, atoms_a)
    _collect_atoms(tree_b, atoms_b)
    atoms = atoms_a | atoms_b
    labels = tuple(sorted(atom_label(key) for key in atoms))
    if len(atoms) > atom_limit:
        return Comparison('unknown', atoms=labels,
                          reason=f'atom limit exceeded: {len(atoms)} > {atom_limit}')

    ordered = sorted(atoms, key=atom_label)
    atom_index = {key: index for index, key in enumerate(ordered)}
    try:
        bdd = _BDD(len(ordered), node_limit)
        left = _tree_bdd(tree_a, atom_index, bdd)
        right = _tree_bdd(tree_b, atom_index, bdd)
        if left == right:
            return Comparison('equivalent', atoms=labels)

        left_only = bdd.apply('and', left, bdd.negate(right))
        right_only = bdd.apply('and', right, bdd.negate(left))
        if left_only == 0:
            return Comparison('a_subset_b', atoms=labels)
        if right_only == 0:
            return Comparison('b_subset_a', atoms=labels)
        if atoms_a != atoms_b:
            return Comparison('unknown', atoms=labels,
                              reason='atom sets differ; leaf implications are not checked')

        assignment = bdd.satisfying_assignment(left_only)
        if assignment is None:
            assignment = bdd.satisfying_assignment(right_only) or {}
        witness = {atom_label(ordered[index]): value
                   for index, value in assignment.items()}
        return Comparison('different', witness=witness, atoms=labels,
                          reason='leaves treated as independent atoms')
    except _TooLarge as exc:
        return Comparison('unknown', atoms=labels, reason=str(exc))


def equivalent(tree_a, tree_b, **kwargs):
    return compare(tree_a, tree_b, **kwargs).result == 'equivalent'


def subset(tree_a, tree_b, **kwargs):
    """True when every model of ``tree_a`` is a model of ``tree_b``."""
    return compare(tree_a, tree_b, **kwargs).result in ('equivalent', 'a_subset_b')


def main(argv=None):
    parser = argparse.ArgumentParser(description='Compare two policy trees as Boolean functions')
    parser.add_argument('left', help='First tree JSON file')
    parser.add_argument('right', help='Second tree JSON file')
    parser.add_argument('--atom-limit', type=int, default=DEFAULT_ATOM_LIMIT)
    parser.add_argument('--node-limit', type=int, default=DEFAULT_NODE_LIMIT)
    args = parser.parse_args(argv)
    try:
        left = json.loads(Path(args.left).read_text(encoding='utf-8-sig'))
        right = json.loads(Path(args.right).read_text(encoding='utf-8-sig'))
        comparison = compare(left, right, atom_limit=args.atom_limit,
                             node_limit=args.node_limit)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(asdict(comparison), indent=2, ensure_ascii=False))
    if comparison.result in ('equivalent', 'a_subset_b', 'b_subset_a'):
        return 0
    return 1 if comparison.result == 'different' else 2


if __name__ == '__main__':
    raise SystemExit(main())
