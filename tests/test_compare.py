from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import random
import tempfile
import unittest

from src.compare import compare, equivalent, main, subset
from src.providers.aws.entry import parse_policy as parse_aws
from src.providers.azure.entry import parse_policy as parse_azure
from src.providers.gcp.entry import parse_policy as parse_gcp
from src.tree import canonicalize, make_node
from policy_support import ROOT


def leaf(name):
    return make_node(name, 'AWS', 'arn:aws', condition_json={'x': name})


def group(name, operator, *children):
    return make_node(name, 'AWS', 'arn:aws', operator, children=list(children))


def majority_trees():
    # Both are minimum-size formulas for majority(a, b, c):
    # (a AND b) OR (c AND (a OR b)) == (a AND c) OR (b AND (a OR c)).
    left = group('left', 'OR',
                 group('ab', 'AND', leaf('a'), leaf('b')),
                 group('c', 'AND', leaf('c'),
                       group('a-or-b', 'OR', leaf('a'), leaf('b'))))
    right = group('right', 'OR',
                  group('ac', 'AND', leaf('a'), leaf('c')),
                  group('b', 'AND', leaf('b'),
                        group('a-or-c', 'OR', leaf('a'), leaf('c'))))
    return left, right


def random_expression(rng, depth):
    if depth == 0 or rng.random() < 0.35:
        return rng.choice(('A', 'B', 'C', 'D', True, False))
    operator = rng.choice(('AND', 'OR', 'NOT'))
    if operator == 'NOT':
        return ('NOT', random_expression(rng, depth - 1))
    return (operator, random_expression(rng, depth - 1),
            random_expression(rng, depth - 1))


def build(expression):
    if isinstance(expression, bool):
        return make_node('true' if expression else 'false', 'AWS', 'arn:aws',
                         'AND' if expression else 'OR')
    if isinstance(expression, str):
        return leaf(expression)
    operator, *operands = expression
    return group(operator.lower(), operator, *(build(operand) for operand in operands))


class CompareTests(unittest.TestCase):
    def test_minimum_majority_trees_are_equivalent(self):
        left, right = majority_trees()
        result = compare(left, right)
        self.assertEqual(result.result, 'equivalent')
        self.assertIsNone(result.witness)
        self.assertEqual(len(result.atoms), 3)

    def test_different_trees_produce_a_counterexample(self):
        left = group('both', 'AND', leaf('a'), leaf('b'))
        right = group('both-and-not', 'AND', leaf('a'),
                      group('not-b', 'NOT', leaf('b')))
        result = compare(left, right)
        self.assertEqual(result.result, 'different')
        self.assertTrue(result.witness)
        self.assertEqual(set(result.witness.values()), {True})
        self.assertEqual(len(result.witness), 2)

    def test_subset_and_superset(self):
        both = group('both', 'AND', leaf('a'), leaf('b'))
        either = group('either', 'OR', leaf('a'), leaf('b'))
        self.assertEqual(compare(both, either).result, 'a_subset_b')
        self.assertEqual(compare(either, both).result, 'b_subset_a')
        self.assertTrue(subset(both, either))
        self.assertFalse(subset(either, both))

    def test_different_atom_sets_are_unknown(self):
        result = compare(leaf('a'), leaf('b'))
        self.assertEqual(result.result, 'unknown')
        self.assertIn('atom sets differ', result.reason)

    def test_empty_groups_are_booleans(self):
        true_tree = make_node('true', 'AWS', 'arn:aws', 'AND')
        false_tree = make_node('false', 'AWS', 'arn:aws', 'OR')
        self.assertEqual(compare(true_tree, true_tree).result, 'equivalent')
        self.assertEqual(compare(false_tree, false_tree).result, 'equivalent')
        self.assertEqual(compare(true_tree, false_tree).result, 'b_subset_a')

    def test_allow_and_deny_shorthands_match_their_expansions(self):
        allow = group('allow', 'ALLOW', leaf('a'), leaf('b'))
        either = group('either', 'OR', leaf('a'), leaf('b'))
        self.assertTrue(equivalent(allow, either))
        deny = group('deny', 'DENY', leaf('a'), leaf('b'))
        not_either = group('not-either', 'NOT',
                           group('either', 'OR', leaf('a'), leaf('b')))
        self.assertTrue(equivalent(deny, not_either))
        self.assertEqual(compare(deny, allow).result, 'different')
        self.assertEqual(compare(group('allow', 'ALLOW'), group('false', 'OR')).result, 'equivalent')
        self.assertEqual(compare(group('deny', 'DENY'), group('true', 'AND')).result, 'equivalent')

    def test_canonicalize_preserves_equivalence_for_examples(self):
        cases = ((parse_aws, 'aws-*.json'),
                 (parse_azure, 'azure-*.json'),
                 (parse_gcp, 'gcp-*.json'))
        for parser, pattern in cases:
            for path in sorted((ROOT / 'examples').glob(pattern)):
                with self.subTest(path=path.name):
                    tree = parser(path.read_text())
                    self.assertTrue(equivalent(tree, canonicalize(tree)))

    def test_generated_trees_compare_equivalent_after_reduction(self):
        rng = random.Random(20261203)
        for index in range(300):
            expression = random_expression(rng, 3)
            with self.subTest(index=index, expression=expression):
                tree = build(expression)
                self.assertTrue(equivalent(tree, canonicalize(tree)))

    def test_atom_limit_returns_unknown(self):
        tree = group('many', 'OR', *(leaf(f'x{i}') for i in range(25)))
        result = compare(tree, tree)
        self.assertEqual(result.result, 'unknown')
        self.assertIn('atom limit', result.reason)

    def test_cli_prints_a_comparison(self):
        left, right = majority_trees()
        with tempfile.TemporaryDirectory() as directory:
            left_path = Path(directory) / 'left.json'
            right_path = Path(directory) / 'right.json'
            left_path.write_text(json.dumps(left))
            right_path.write_text(json.dumps(right))
            output = StringIO()
            with redirect_stdout(output):
                status = main([str(left_path), str(right_path)])
        self.assertEqual(status, 0)
        payload = json.loads(output.getvalue())
        self.assertEqual(payload['result'], 'equivalent')


if __name__ == '__main__':
    unittest.main()
