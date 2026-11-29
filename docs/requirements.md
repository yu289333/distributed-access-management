# Requirements

## 1. Use cases

1. Read a policy file, usually JSON, through an entry point for AWS, Azure, GCP, or another source (for example, `awsPolicyEntry.py`, `azurePolicyEntry.py`, or `gcpPolicyEntry.py`). Convert it into a tree whose leaves define sets and whose non-leaf nodes combine child sets through set operations.
2. Optionally store the policy tree in PostgreSQL.
3. Compare how two policies combine their leaf-defined sets. Make their operation trees easier to compare by reducing each to a reproducible form. When describing a set difference, distinguish the portion included only by the first expression from the portion included only by the second.

## 2. Constraints

- `db/policy.sql` defines the tree structure. During processing, a policy may be represented as a JSON tree or a Python data structure.
- Preserve each leaf's original condition in `condition_raw` and identify its format in `condition_raw_type`. When the format is JSON, `condition_json` may hold the decoded condition. When the format differs from CEL, `condition_cel` may hold a CEL translation.
- Isolate provider-specific intake code in separate modules. Keep shared format conversions, including JSON-to-CEL routines, in a provider-independent module. Tree reduction and comparison must also be provider-independent.
- Treat leaf definitions as symbolic sets in a shared universe. Reduction must preserve the set denoted by the input tree and comparison must work without evaluating a request.
- The same input must yield the same reduced tree on every run. Distinct reduced trees may still denote the same set. A structural mismatch alone is insufficient evidence of a difference in the sets the policies describe.

## 3. Design ideas

1. Start at the leaves. First collapse every singleton intersection or union: `AND(X)` and `OR(X)` both reduce to `X`. Process children before their parent so chains of singleton operations collapse in one bottom-up pass. Preserve unary `NOT(X)`, which denotes the complement of `X`.
2. Visit the remaining operations bottom-up. At each parent, consider a fixed list of set-preserving rewrites on its already reduced children. Prefer the candidate with the fewest immediate children, then the smallest subtree depth (a leaf has depth zero). Exclude regroupings that merely insert another copy of the parent operator to hide children one level lower.
3. Make ties reproducible. Sort children of commutative operators by a stable structural key based on operators and leaf definitions. Use that same key to break remaining ties between candidates. Reapply singleton cleanup when a rewrite leaves an intersection or union with one child.
4. For example, `OR(NOT(A), NOT(B), C)` can reduce to `OR(NOT(AND(A, B)), C)` by grouping the two complemented sets. Both forms have three non-leaf nodes. The second has two immediate children at the root instead of three, so it wins even though its depth increases from two to three.
