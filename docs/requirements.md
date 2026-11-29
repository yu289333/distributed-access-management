# Requirements

## 1. Use cases
### Goal
The goal is to make (security) policies shareable among all different applications and systems.

### Problems
The difficulty is that they are all expressed or defined in different formats. Although many are defined in JSON, their structures differ. Converting a policy from one format to another is difficult. Many policy standardization efforts, such as XACML, have not been able to prevail.

### Solution ideas
The common scheme is that each policy is a tree of set operations, with leaves representing set definitions nd internal nodes representing set operations. Converting a policy to a different format requires converting 1) each leaf of set definition to the target definition format, and 2) the internal node tree structure to the target tree structure. For converting a leaf node set definition to another, the difficulty is defining a canonical vocabulary to refer to the objects. CEL seems to be best suited as the canonical set definition language. To convert a set operation tree to another, it'd be best if we can find a canonical tree structure. The brute force approach is to develop code to work on each pair of policy tree structures. 

### Example use cases
1. Read a cloud provider's policy file, usually JSON, through an entry point for AWS, Azure, GCP, or another source (for example, `awsPolicyEntry.py`, `azurePolicyEntry.py`, or `gcpPolicyEntry.py`). Convert it to a policy file for another cloud provider.
   Convert it into a tree whose leaves define sets and whose non-leaf nodes combine child sets through set operations.
3. Store the input policy tree in a PostgreSQL DB so that the policy can be edited by a GUI application before being pushed to the same or different target system.
4. Compare two policies of different formats to determine if they are 1) equivalent, 2) less or broader in scope, 3) different subtrees.

## 2. Coding ideas

- `db/policy.sql` defines the policy data structures. During processing, a policy may be represented as a JSON tree or a Python data structure.
- Preserve each leaf's original condition in `condition_raw` and identify its format in `condition_raw_type`. When the format is JSON, `condition_json` may hold the decoded condition. When the format differs from CEL, `condition_cel` may hold a CEL translation.
- Isolate provider-specific intake code in separate modules. Keep shared format conversions, including JSON-to-CEL routines, in a provider-independent module. Tree reduction and comparison must also be provider-independent.
- Treat leaf definitions as symbolic sets in a shared universe. Reduction must preserve the set denoted by the input tree, and comparison must work without evaluating a request.
- The same input must yield the same reduced tree on every run. Distinct reduced trees may still denote the same set. A structural mismatch alone is insufficient evidence of a difference in the sets the policies describe.

## 3. Canonical tree ideas

1. Start at the leaves. First collapse every singleton intersection or union: `AND(X)` and `OR(X)` both reduce to `X`. Process children before their parent so chains of singleton operations collapse in one bottom-up pass. Preserve unary `NOT(X)`, which denotes the complement of `X`.
2. Visit the remaining operations bottom-up. At each parent, consider a fixed list of set-preserving rewrites on its already reduced children. Prefer the candidate with the fewest immediate children, then the smallest subtree depth (a leaf has depth zero). Exclude regroupings that merely insert another copy of the parent operator to hide children one level lower.
3. Make ties reproducible. Sort children of commutative operators by a stable structural key based on operators and leaf definitions. Use that same key to break remaining ties between candidates. Reapply singleton cleanup when a rewrite leaves an intersection or union with one child.
4. For example, `OR(NOT(A), NOT(B), C)` can reduce to `OR(NOT(AND(A, B)), C)` by grouping the two complemented sets. Both forms have three non-leaf nodes. The second has two immediate children at the root instead of three, so it wins even though its depth increases from two to three.
