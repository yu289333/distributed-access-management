# Distributed Access Management — Data & IR Design

> **Purpose:** Consolidated architectural design for cross-provider policy representation, storage, conversion, and semantic comparison, evolving the initial schema in [`db/policy_1.sql`](../db/policy_1.sql) and requirements in [`docs/requirements.md`](./requirements.md).

---

## 1. The Canonical Policy Tree Question

**Core question:** *Is there a canonical policy tree that is unique and from which all equivalent trees can be derived?*

- **For a compact, human-editable `AND` / `OR` / `NOT` *tree*: No.**
- **For semantic uniqueness (ignoring size or moving from a tree to a DAG): Yes.**

### 1.1 Why a compact `AND` / `OR` / `NOT` tree cannot be uniquely canonical
Treating leaf `set_definition` predicates as independent symbols in a universe $U$ makes a policy tree an expression in a **free Boolean algebra**. In that algebra:

1. **Minimal `AND`/`OR`/`NOT` trees are not unique.**
   Even with deterministic tie-breaking, structurally distinct trees of identical minimum size can denote the exact same set—for example, XNOR:
   - `OR(AND(A, B), AND(NOT(A), NOT(B)))` (2 root children, depth 3, 4 leaf occurrences)
   - `AND(OR(A, NOT(B)), OR(NOT(A), B))` (2 root children, depth 3, 4 leaf occurrences)

   Finding a minimum-size multi-level Boolean tree is computationally intractable ($\Sigma_2^P$-hard / NP-hard in general) and unstable under small GUI edits.

2. **Unique tree forms exist, but suffer exponential blowup and lose structure:**
   - **Canonical Full DNF / Full CNF over essential variables** (eliminating vacuous leaves such as `B` in `OR(A, AND(A, B))`, then sorting minterms/maxterms by a canonical leaf order): **Unique** as a tree, and every equivalent tree can be derived from it—**but** it grows up to $O(2^n)$ in the number of leaves and destroys human-authored grouping.
   - **Blake Canonical Form** (disjunction of *all* prime implicants, sorted deterministically): **Unique** tree and automatically removes vacuous variables, **but** can have $\Omega(3^n / n)$ terms and retains redundant consensus terms.

3. **ROBDDs provide exact uniqueness *as a DAG*:**
   Given a fixed total order on normalized leaves, every Boolean function has a **provably unique Reduced Ordered Binary Decision Diagram (ROBDD)**:
   $$T_1 \equiv T_2 \iff \text{ROBDD}(T_1) \cong \text{ROBDD}(T_2)$$
   Because an ROBDD is a DAG of `IF-THEN-ELSE` nodes rather than an `AND`/`OR`/`NOT` tree, it is best used as the **semantic comparison engine (IR Layer 2)** rather than the GUI-editable database tree.

### 1.2 Review of Section 3 Bottom-Up Reduction Rules
The bottom-up local rewrite rules in [`docs/requirements.md`](./requirements.md) (Section 3) are a useful **syntactic normalizer**, but they contain one critical trap in Rule 2:

> *"Prefer the candidate with the fewest immediate children, then the smallest subtree depth (a leaf has depth zero)."*

Because unary `NOT(...)` **always has 1 immediate child**, whereas `AND(...)` and `OR(...)` always have $\ge 2$ children after singleton collapse:
- `OR(NOT(A), NOT(B), C)` (3 children) $\to$ `OR(NOT(AND(A, B)), C)` (2 children) $\to$ `NOT(AND(A, B, NOT(C)))` (**1 child!**)
- `AND(A, B)` (2 children) loses to `NOT(OR(NOT(A), NOT(B)))` (**1 child!**)

Any De Morgan candidate that wraps the root in `NOT(...)` would beat positive `AND`/`OR` nodes.

**Fix for syntactic normalization:**
Rank candidates by:
1. Total leaf occurrences (literal count)
2. Total node / operator count
3. Subtree depth
4. Root operator preference (prefer positive `AND`/`OR` over `NOT` on ties)
5. Deterministic structural sort key

For internal normalization, pushing `NOT` down to leaves (**Negation Normal Form / NNF**), flattening nested `AND`/`OR`, removing duplicates/absorption, and sorting children deterministically is simpler and avoids introducing spurious top-level `NOT` wrappers. Target-specific groupings like `NOT(AND(A, B))` can be applied at export time if the target format prefers them.

---

## 2. IAM Data Models & Scope of a Logic-Tree IR

Different IAM products use fundamentally different policy data structures:

| Product | Core Data Structure | Combinators | Decision Model | Fit for Logic-Tree IR |
| :--- | :--- | :--- | :--- | :--- |
| **Auth0 Core RBAC** | Relational mapping (`User -> Role -> Permission` per API/Org) | Additive set union only | `Allow` (implicit deny) | Direct (flat `PERMIT` rules) |
| **Auth0 Actions** | Imperative JavaScript (`onExecutePostLogin`) | Arbitrary code | Arbitrary | Out of scope (non-declarative) |
| **Auth0 FGA (OpenFGA)** | Type relation graph + `(user, relation, object)` tuples | `union`, `intersection`, `but not` + graph traversal (`from`) | Graph reachability | Partial (only bounded-depth snapshots; recursive ReBAC is graph-based) |
| **PingAuthorize (XACML/ALFA)** | 3-tier tree (`PolicySet` $\to$ `Policy` $\to$ `Rule`) + `Target` filters | `DenyOverrides`, `PermitOverrides`, `FirstApplicable` | 4-valued (`PERMIT`, `DENY`, `NOT_APPLICABLE`, `INDETERMINATE`) | Direct (with explicit `Effect` + combining algorithms) |
| **AWS IAM / Azure RBAC / GCP IAM** | Statement lists (`Effect`, `Principal`, `Action`, `Resource`, `Condition`) | Explicit `Deny` overrides `Allow` | `Allow` / `Explicit Deny` / `Implicit Deny` | Direct (with 4 IAM dimensions + `Effect`) |
| **AWS Cedar** | Flat `permit`/`forbid` rules + entity schema | `forbid` overrides `permit` | `Allow` / `Forbid` | Direct (designed for SMT equivalence/subset checks) |
| **OPA Rego** | Datalog / logic programming over JSON | Unification & comprehensions | Arbitrary rules | Out of scope (Turing-complete; equivalence is undecidable) |

**Design implications for our IR:**
1. **Do not flatten `Allow` and `Deny` prematurely.** Preserving combining semantics and `PERMIT`/`DENY` effects is essential for lossless conversion (e.g., to/from AWS IAM or PingAuthorize).
2. **Tag leaves with IAM dimensions (`PRINCIPAL`, `ACTION`, `RESOURCE`, `CONDITION`).** Exporters (especially AWS IAM and Azure RBAC) need `Action` and `Resource` structured cleanly rather than reverse-engineered from an unstructured CEL blob.

---

## 3. `Allow` vs. `Deny` Composition Algebra

Assuming `A`, `B`, `C` are separate rules/statements:
- **`Allow(A, B, C) = OR(A, B, C)`** holds for a standalone allow-only policy.
- **`Deny(A, B, C)` is NOT equivalent to `NOT(OR(A, B, C))`:**
  1. **Default-deny semantics (`Not Denied` $\neq$ `Allowed`):** A policy containing only `Deny(A, B, C)` and no `Allow` rules permits $\emptyset$, not $\text{NOT}(\text{OR}(A, B, C))$.
  2. **Composition breaks:** `Allow` rules compose via **union (`OR`)**, whereas `Deny` rules compose via **intersection of complement (`AND NOT`)**. A standalone `NOT(Y)` node loses whether it came from a `Deny` rule or a negated condition inside an `Allow` rule.

### Dual-Tree Representation `(Allow, Deny)`
Represent any policy or subtree as a pair of pure set expressions `(Allow, Deny)`:
- `Allow(A, B, C)` $\mapsto$ `(Allow = OR(A, B, C), Deny = FALSE)`
- `Deny(A, B, C)` $\mapsto$ `(Allow = FALSE, Deny = OR(A, B, C))`

Combining two subtrees $(A_1, D_1)$ and $(A_2, D_2)$ is then exact:
- **`DENY_OVERRIDES` (AWS, Azure, GCP, Cedar, standard PingAuthorize):**
  $$(A_1 \lor A_2,\; D_1 \lor D_2)$$
- **`PERMIT_OVERRIDES`:**
  $$(A_1 \lor A_2,\; (D_1 \lor D_2) \land \neg(A_1 \lor A_2))$$
- **`FIRST_APPLICABLE` (ordered sequence, PingAuthorize/XACML):**
  $$(A_1 \lor (\neg(A_1 \lor D_1) \land A_2),\; D_1 \lor (\neg(A_1 \lor D_1) \land D_2))$$
- **With `Target` filter $T$:**
  $$(T \land A,\; T \land D)$$

Only at the final evaluation/comparison boundary do we collapse the pair into a single effective set:
$$\text{EffectiveAllow} = \begin{cases} A_{\text{total}} \land \neg D_{\text{total}} & \text{if } \text{DEFAULT\_DENY} \\ A_{\text{total}} \lor \neg D_{\text{total}} & \text{if } \text{DEFAULT\_ALLOW} \end{cases}$$

---

## 4. Dual-Layer Intermediate Representation (IR)

```
Provider JSON / Policy (AWS / Azure / GCP / PingAuthorize)
        │
        ▼  [Provider Intake Parser]
┌──────────────────────────────────────────────────────────┐
│ IR Layer 1: Structured Policy Tree (PostgreSQL + AST)    │
│  • policy_document (metadata + default_effect)           │
│  • policy_node: COMBINER | RULE | LOGIC | LEAF           │
│  • set_definition: dimension + raw/json/cel/canonical    │
└───────┬──────────────────────────────────────────┬───────┘
        │ [Target Exporter]                        │ [Layer 1 → Layer 2 Compiler]
        ▼                                          ▼
Target Provider JSON                 ┌───────────────────────────────────────┐
                                     │ IR Layer 2: Semantic Comparison IR    │
                                     │  • AtomRegistry (canonical leaf table)│
                                     │  • CompiledPolicy(allow, deny)        │
                                     │  • ROBDD (exact symbolic canonical)   │
                                     │  • Optional SMT/Z3 (leaf semantics)   │
                                     └───────────────────────────────────────┘
```

---

### 4.1 IR Layer 1: Persistent & Editable Schema (`policy1.sql`)

Improvements over the initial [`db/policy_1.sql`](../db/policy_1.sql) draft:
- Fixes SQL syntax and table creation order (`set_definition` created before `policy_node` references it).
- Moves `child_position` from `set_definition` to `policy_node` so internal nodes (`COMBINER`, `RULE`, `LOGIC`) also preserve ordering.
- Adds `policy_document` with `default_effect` and `root_node_id` to load/manage an entire policy tree cleanly.
- Enforces node-kind invariants via `CHECK` constraints (`COMBINER`, `RULE`, `LOGIC`, `LEAF`).
- Adds `dimension`, `cel_canonical`, and `cel_hash` to `set_definition` for cross-provider leaf identity.

```sql
-- Proposed IR Layer 1 schema (PostgreSQL)

CREATE TYPE set_operator        AS ENUM ('AND', 'OR', 'NOT');
CREATE TYPE combining_algorithm AS ENUM ('DENY_OVERRIDES', 'PERMIT_OVERRIDES', 'FIRST_APPLICABLE');
CREATE TYPE effect_type         AS ENUM ('PERMIT', 'DENY');
CREATE TYPE default_effect_type AS ENUM ('DEFAULT_DENY', 'DEFAULT_ALLOW');
CREATE TYPE node_kind           AS ENUM ('COMBINER', 'RULE', 'LOGIC', 'LEAF');
CREATE TYPE predicate_dimension AS ENUM ('PRINCIPAL', 'ACTION', 'RESOURCE', 'CONDITION', 'GENERAL');

CREATE TABLE policy_document (
    id              serial PRIMARY KEY,
    name            text NOT NULL,
    display_name    text,
    comment         text,
    provider        text,               -- e.g., 'aws_iam', 'azure_rbac', 'gcp_iam', 'ping_authorize'
    provider_detail text,
    default_effect  default_effect_type NOT NULL DEFAULT 'DEFAULT_DENY',
    root_node_id    integer,            -- FK added after policy_node is created
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE set_definition (
    id                 serial PRIMARY KEY,
    dimension          predicate_dimension NOT NULL DEFAULT 'GENERAL',
    condition_raw      text,
    condition_raw_type text,            -- e.g., 'aws_json', 'alfa', 'cel', 'xacml_xml'
    condition_json     jsonb,
    condition_cel      text,
    cel_canonical      text,            -- normalized CEL (whitespace/commutativity/aliases resolved)
    cel_hash           text             -- SHA-256 of (dimension, cel_canonical) for fast matching
);

CREATE INDEX idx_set_def_hash ON set_definition (cel_hash);

CREATE TABLE policy_node (
    id                   serial PRIMARY KEY,
    document_id          integer NOT NULL REFERENCES policy_document(id) ON DELETE CASCADE,
    parent_id            integer REFERENCES policy_node(id) ON DELETE CASCADE,
    child_position       integer NOT NULL DEFAULT 0 CHECK (child_position >= 0),
    node_kind            node_kind NOT NULL,
    name                 text,
    display_name         text,
    comment              text,

    -- Fields populated strictly according to node_kind:
    combining_algorithm  combining_algorithm,
    target_node_id       integer REFERENCES policy_node(id) ON DELETE SET NULL,
    effect               effect_type,
    logic_operator       set_operator,
    set_definition_id    integer REFERENCES set_definition(id) ON DELETE RESTRICT,

    CONSTRAINT chk_node_kind_fields CHECK (
        (node_kind = 'COMBINER'
            AND combining_algorithm IS NOT NULL
            AND effect IS NULL
            AND logic_operator IS NULL
            AND set_definition_id IS NULL)
        OR
        (node_kind = 'RULE'
            AND effect IS NOT NULL
            AND combining_algorithm IS NULL
            AND target_node_id IS NULL
            AND logic_operator IS NULL
            AND set_definition_id IS NULL)
        OR
        (node_kind = 'LOGIC'
            AND logic_operator IS NOT NULL
            AND combining_algorithm IS NULL
            AND target_node_id IS NULL
            AND effect IS NULL
            AND set_definition_id IS NULL)
        OR
        (node_kind = 'LEAF'
            AND set_definition_id IS NOT NULL
            AND combining_algorithm IS NULL
            AND target_node_id IS NULL
            AND effect IS NULL
            AND logic_operator IS NULL)
    )
);

CREATE INDEX idx_policy_node_doc_parent ON policy_node (document_id, parent_id, child_position);

ALTER TABLE policy_document
    ADD CONSTRAINT fk_policy_document_root
    FOREIGN KEY (root_node_id) REFERENCES policy_node(id)
    ON DELETE SET NULL DEFERRABLE INITIALLY DEFERRED;
```

#### Provider Mapping Examples into Layer 1
- **AWS IAM Policy:**
  - `COMBINER(DENY_OVERRIDES)`
    - `RULE(PERMIT)` $\to$ `LOGIC(AND)` $\to$ `[LEAF(ACTION, ...), LEAF(RESOURCE, ...), LEAF(CONDITION, ...)]`
    - `RULE(DENY)` $\to$ `LOGIC(AND)` $\to$ `[LOGIC(NOT) -> LEAF(ACTION, ...), LEAF(RESOURCE, ...)]` *(models `NotAction` losslessly)*
- **PingAuthorize `PolicySet` / `Policy`:**
  - `COMBINER(DENY_OVERRIDES)` $\to$ `COMBINER(FIRST_APPLICABLE, target_node_id=...)` $\to$ `[RULE(PERMIT), RULE(DENY)]`
- **Auth0 Core RBAC Role:**
  - `COMBINER(PERMIT_OVERRIDES)` $\to$ `[RULE(PERMIT) -> LOGIC(AND)[LEAF(PRINCIPAL, role), LEAF(ACTION, perm), LEAF(RESOURCE, api)]]`

---

### 4.2 IR Layer 2: Compiled Semantic & Comparison Data Structures (Python)

IR Layer 2 compiles Layer 1 trees into a pure mathematical representation for deterministic comparison without request evaluation.

```python
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, FrozenSet, Literal, Optional, Tuple, Union


class Dimension(str, Enum):
    PRINCIPAL = "PRINCIPAL"
    ACTION = "ACTION"
    RESOURCE = "RESOURCE"
    CONDITION = "CONDITION"
    GENERAL = "GENERAL"


# ------------------------------------------------------------
# 1. Atom Registry: Shared symbolic universe across policies
# ------------------------------------------------------------

@dataclass(frozen=True, order=True)
class AtomKey:
    """Canonical identity of a leaf predicate across all providers."""
    dimension: Dimension
    cel_canonical: str


@dataclass(frozen=True)
class Atom:
    var_id: int               # 1..N integer variable ID for ROBDD / SAT
    key: AtomKey
    cel_hash: str
    sample_raw: Optional[str] = None


class AtomRegistry:
    """Assigns a deterministic variable ID to each unique AtomKey."""
    def __init__(self) -> None:
        self._by_key: Dict[AtomKey, Atom] = {}
        self._by_id: Dict[int, Atom] = {}

    def intern(self, key: AtomKey, cel_hash: str, sample_raw: Optional[str] = None) -> Atom:
        if key in self._by_key:
            return self._by_key[key]
        var_id = len(self._by_key) + 1
        atom = Atom(var_id=var_id, key=key, cel_hash=cel_hash, sample_raw=sample_raw)
        self._by_key[key] = atom
        self._by_id[var_id] = atom
        return atom

    def ordered_keys(self) -> Tuple[AtomKey, ...]:
        """Deterministic BDD variable order independent of policy input order."""
        return tuple(sorted(self._by_key.keys()))


# ------------------------------------------------------------
# 2. Pure Boolean AST (compiled output of Layer 1)
# ------------------------------------------------------------

@dataclass(frozen=True)
class BoolConst:
    value: bool


@dataclass(frozen=True)
class BoolVar:
    var_id: int


@dataclass(frozen=True)
class BoolNot:
    child: BoolExpr


@dataclass(frozen=True)
class BoolAnd:
    children: Tuple[BoolExpr, ...]


@dataclass(frozen=True)
class BoolOr:
    children: Tuple[BoolExpr, ...]


BoolExpr = Union[BoolConst, BoolVar, BoolNot, BoolAnd, BoolOr]


@dataclass(frozen=True)
class CompiledPolicy:
    """
    Intermediate dual-tree result of compiling Layer 1 combining algorithms.
    Keeping (allow_expr, deny_expr) separate makes multi-policy composition exact.
    """
    allow_expr: BoolExpr
    deny_expr: BoolExpr
    default_effect: Literal["DEFAULT_DENY", "DEFAULT_ALLOW"] = "DEFAULT_DENY"

    def effective_allow(self) -> BoolExpr:
        """Single pure boolean expression for 'Is request X permitted?'."""
        if self.default_effect == "DEFAULT_DENY":
            return BoolAnd((self.allow_expr, BoolNot(self.deny_expr)))
        return BoolOr((self.allow_expr, BoolNot(self.deny_expr)))


# ------------------------------------------------------------
# 3. Canonical Decision Layer (ROBDD + Comparison Result)
# ------------------------------------------------------------

@dataclass(frozen=True)
class SemanticSignature:
    """
    Canonical representation of a policy's effective allowed set.
    With a shared BDDManager and AtomRegistry variable order,
    two policies are symbolically equivalent iff bdd_node == other.bdd_node.
    """
    bdd_node: int
    essential_vars: FrozenSet[int]   # variables that actually affect the outcome


class ScopeRelation(str, Enum):
    EQUIVALENT = "EQUIVALENT"        # A == B
    SUBSET = "SUBSET"                # A ⊂ B (A is strictly narrower than B)
    SUPERSET = "SUPERSET"            # A ⊃ B (A is strictly broader than B)
    DISJOINT = "DISJOINT"            # A ∩ B == ∅
    OVERLAPPING = "OVERLAPPING"      # A \ B ≠ ∅ and B \ A ≠ ∅ and A ∩ B ≠ ∅


@dataclass(frozen=True)
class PolicyDiffResult:
    relation: ScopeRelation
    only_in_left_bdd: int            # A ∧ ¬B
    only_in_right_bdd: int           # B ∧ ¬A
    left_witnesses: Tuple[Dict[int, bool], ...] = field(default_factory=tuple)
    right_witnesses: Tuple[Dict[int, bool], ...] = field(default_factory=tuple)
```

---

## 5. Layer 1 $\to$ Layer 2 Compilation & Comparison Workflow

1. **Compile Layer 1 bottom-up into `(allow_expr, deny_expr)`:**
   - `LEAF` $\to$ `BoolVar(registry.intern(AtomKey(dimension, cel_canonical), cel_hash).var_id)`
   - `LOGIC` $\to$ `BoolAnd` / `BoolOr` / `BoolNot`
   - `RULE(PERMIT)` $\to$ `(child_expr, BoolConst(False))`; `RULE(DENY)` $\to$ `(BoolConst(False), child_expr)`
   - `COMBINER` $\to$ fold children using `DENY_OVERRIDES`, `PERMIT_OVERRIDES`, or `FIRST_APPLICABLE`, and multiply by `target_expr` if `target_node_id` is present.
2. **Lower `CompiledPolicy.effective_allow()` to ROBDD:**
   - Use a shared `BDDManager` ordered by `AtomRegistry.ordered_keys()`.
   - Compute `only_in_a = bdd_a & ~bdd_b` and `only_in_b = bdd_b & ~bdd_a`:
     - Both `FALSE` $\to$ `EQUIVALENT`
     - `only_in_a == FALSE`, `only_in_b != FALSE` $\to$ `SUBSET` ($A$ is narrower)
     - `only_in_b == FALSE`, `only_in_a != FALSE` $\to$ `SUPERSET` ($A$ is broader)
     - `bdd_a & bdd_b == FALSE` $\to$ `DISJOINT`
     - Otherwise $\to$ `OVERLAPPING` (extract witness cubes or Irredundant Sum-of-Products subtrees from `only_in_a` / `only_in_b` to pinpoint differing subtrees).
3. **Optional Leaf-Semantics Upgrade (SMT / Z3):**
   - In symbolic mode, distinct `AtomKey`s are independent Boolean variables.
   - To detect semantic relationships across leaves (e.g., `action == "s3:GetObject"` implies `action.startsWith("s3:")`, or `amount < 100` implies `amount < 500`), parse `Atom.key.cel_canonical` into Z3 predicates and check `unsat((eff_a & ~eff_b) & leaf_axioms)` using the exact same Layer 1 and Layer 2 structures.
