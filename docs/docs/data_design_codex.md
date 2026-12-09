# Policy conversion, editing and comparison

**Status** — Proposed design for the [policy sharing requirements](../requirements.md). This proposal builds on the editable tree and separate comparison representation in [Antigravity’s design](../data_design_gemini.md).

## 1. What a successful conversion means

A user imports a policy, optionally edits it, and exports it to the same system or another provider. The user needs to know which permissions the conversion preserves, adds or removes, and where the result is uncertain.

For a cross-provider conversion, first agree on the principals, resources, operations and request context in scope. Represent the source and target in this shared universe. If their allowed sets are S and T, report additions as `T AND NOT(S)` and removals as `S AND NOT(T)`. For a policy that will be combined with other policies, also compare explicit denials and the rules for resolving conflicting decisions. Two deny-only policies can both grant nothing while imposing different restrictions on a later grant.

## 2. Representations and data flow

```mermaid
flowchart TD
    Input[Provider policy] --> Parser[Source adapter]
    Parser --> Source[Editable source tree]
    Source <--> Store[(PostgreSQL)]
    Store <--> Editor[Policy editor]
    Source --> Native[Same-provider export]
    Source --> Map[Vocabulary mapping and condition translation]
    Map --> Common[Provider-independent tree]
    Common --> Reduce[Bottom-up reduction]
    Reduce --> Reduced[Derived tree]
    Reduced --> Emit[Target adapter]
    Emit --> Target[Target policy]
    Target --> Reimport[Reimport with target adapter]
    Reimport --> Compare[Compare in shared vocabulary]
    Common --> Compare
    Compare --> Report[Conversion report]
```

| Representation | What it preserves | Lifetime |
| --- | --- | --- |
| Editable source tree | Original conditions, source locations, grouping, order, rule effects and provider metadata | In memory, optionally persisted and versioned |
| Provider-independent tree | Mapped predicates, symbolic set operations, rule composition and links to source nodes | Derived for a specified vocabulary and mapping version |
| Compiled comparison representation | Expressions for permissions and restrictions, with optional decision diagrams or solver constraints | Derived for a comparison under stated assumptions |

The source tree remains authoritative for editing. The editor can display a reduced view and trace each result back to its source nodes. Conversion can run entirely in memory. Reimporting the emitted target checks what the exporter actually wrote, including any grouping or defaults introduced by the target format.

## 3. Editable data model

Use three principal tables. The following describes the proposed contract for a future schema migration from the [current draft](../../db/policy_1.sql).

| Table | Core fields | Responsibility |
| --- | --- | --- |
| `policy_document` | `id`, `provider`, `provider_detail`, `revision`, `root_node_id`, `default_effect`, source payload | Own a policy revision and retain fields needed for faithful export |
| `policy_node` | `id`, `document_id`, `parent_id`, `child_position`, `kind`, source path, kind-specific fields | Record each occurrence in the tree, including ordered rules |
| `set_definition` | `id`, `dimension`, `condition_raw`, `condition_raw_type`, `condition_json`, `condition_cel`, dialect and translation version | Preserve an immutable predicate and its optional decoded and translated forms |

Keep `condition_raw` with its declared format. Retain the original payload when exact source spelling matters, since decoded JSON can lose formatting. An edit to a shared predicate creates a new definition and redirects only the edited occurrences. Track the active representation for each edit and regenerate dependent forms before reuse.

### Node kinds

| Kind | Meaning | Children |
| --- | --- | --- |
| `LEAF` | References one set definition | None |
| `LOGIC` | Applies `operator_onChildren` | Exactly one for `NOT`, one or more for `AND` and `OR` in the source tree |
| `RULE` | Records an explicit effect and its source spelling | One predicate subtree |
| `COMBINER` | Records how a policy combines rule outcomes | Rules or nested combiners, with an optional separately identified target predicate |

A pure set expression may have a leaf or logic root. A decision policy may have a rule or combiner root. Keep source effects available for round-trip export. When compiling a rule, consume the effect once as rule metadata. Including it again as a request predicate would incorrectly require requests to carry an effect.

### Integrity and editing

- Use document-scoped foreign keys for parent, root and target references. A target predicate has a distinct edge role so it cannot also participate as an ordinary rule.
- Validate one root, reachability, absence of cycles, node arity and legal child kinds at transaction commit. Require unique positions among ordered siblings. Preserve source positions independently of how a derived expression is sorted.
- Save a revision atomically. Check the editor’s expected revision to detect concurrent edits. A failed validation rolls back the complete edit.
- Keep vocabulary mappings and conversion reports versioned separately. Record the source revision and mapping version used for each result so later mapping changes can be audited.

## 4. Shared vocabulary and conversion fidelity

CEL supplies expression syntax. A vocabulary defines the meaning, type and scope of each name. Start with `principal.id`, `action`, `resource.type`, `resource.id` and typed context attributes. Specify identifier namespaces, case rules, missing attributes, wildcard behavior and the universe for complements. Resolve identity and resource mappings explicitly for each conversion.

For example, consider a source rule for `s3:GetObject` on a particular bucket prefix. A candidate common predicate is:

```cel
resource.type == "storage.object" &&
action == "read" &&
resource.id.startsWith("archive/reports/")
```

Here `archive/reports/` belongs to an agreed logical resource namespace. The mapping must establish which source and target objects it covers. If the target can grant reads only across the entire archive, the report should identify reads outside `reports/` as potential additions. A matching action name alone cannot establish equivalent scope.

Each adapter declares the constructs it can read and emit. Each mapping records its direction, source dialect, target construct, preconditions, vocabulary version and evidence. Describe the target relative to the source as **exact**, **broader**, **narrower**, **incomparable**, **unsupported** or **unknown**. Unsupported means the adapter lacks a representation. Unknown means the relationship remains unresolved.

Check the whole policy after conversion. Broadening a deny predicate can narrow effective permissions. A leaf-level classification therefore cannot determine the overall result. Return a diagnostic with the affected source paths for any unsupported construct. Require an explicit choice before exporting a known approximation as a deployable policy.

### Predicate identity

For a mapped leaf, use a stable key containing the vocabulary version, dimension, typed normalized predicate and relevant scope. For an untranslated leaf, use a provider-qualified key containing dialect, field context, raw type and a losslessly normalized payload. Retain opaque leaves even if CEL conversion is unavailable. Use hashes for lookup and verify the underlying keys for equality.

## 5. Rule composition

Keep provider interpretation in adapters. The shared compiler combines only the semantics declared by an adapter. For a supported two-valued predicate model, let P and D be the unions of matching permit and deny predicates at a combiner. Let U be the shared universe.

| Combining algorithm | Resolved permit | Resolved deny |
| --- | --- | --- |
| Deny overrides | `P AND NOT(D)` | `D` |
| Permit overrides | `P` | `D AND NOT(P)` |

For first-applicable rules, visit children in source order. Each child contributes its resolved decisions only within the region left undecided by preceding children. Apply a target filter to both outcomes. Pass the disjoint resolved sets to the parent. Retain the original rules for editing and explanation.

Apply the document default once at the decision boundary. Default deny permits only the resolved permit set. Default allow additionally permits the undecided region `U ∖ (resolved_permit OR resolved_deny)`. For example, a request matching both effects under deny-overrides remains denied even with default allow.

Represent missing groups as empty sets. A standalone deny-only document under default deny grants nothing. Preserve its denial set when composing it with other documents. If evaluation errors, external policies or provider-specific precedence affect a decision, record those dependencies and limit the comparison claim to the modeled behavior.

## 6. Bottom-up tree reduction

Return a derived tree with source references. Reduce only within pure set expressions. Preserve rule boundaries, ordered combiners and the scope of complements.

1. Visit children before their parent. Collapse `AND(X)` and `OR(X)` to `X`. Preserve unary complement and eliminate `NOT(NOT(X))`.
2. Flatten adjacent identical associative operators, remove duplicate operands and apply absorption, such as `OR(A, AND(A, B)) → A`.
3. Consider a fixed list of equivalent local rewrites, including grouping complemented siblings. Exclude artificial regrouping under the same operator and adding an outer negation solely to reduce the root’s child count.
4. Keep candidates with the fewest non-leaf nodes. Group them by root operator. Within each group rooted at `AND` or `OR`, keep those with the fewest immediate children. Across all survivors, prefer smaller depth and then the smallest structural key. Sort commutative children by their structural keys.
5. Repeat cleanup until stable. Orient each rewrite in one direction and test that a second reduction yields the same tree.

The operator-count guard refines the [original child-count preference](../requirements.md#3-canonical-tree-ideas). It prevents `AND(A, B)` from expanding into `NOT(OR(NOT(A), NOT(B)))` merely to obtain one root child.

| Candidate | Operators | Root children | Depth |
| --- | ---: | ---: | ---: |
| `OR(NOT(A), NOT(B), C)` | 3 | 3 | 2 |
| `OR(NOT(AND(A, B)), C)` | 3 | 2 | 3 |

The second candidate wins on child count. The goal is reproducibility under the chosen rules. Different reduced trees can still denote the same set.

## 7. Comparison and explanations

| Mode | Question | Result |
| --- | --- | --- |
| Structural | Which source or reduced subtrees changed? | Matched nodes, edits and source paths |
| Symbolic | Which relationships follow from set algebra over shared predicates? | Directional set differences and symbolic witnesses |
| Predicate-aware | Which differences are possible under known predicate relationships? | Proven relations, feasible examples or unresolved conditions |

For example, `amount < 100` implies `amount < 500` when both refer to the same numeric attribute and unit. Independent symbols alone leave open the possibility that only the first holds. A predicate-aware comparison can rule out that region.

For optional ROBDD comparison, collect both trees’ predicate keys, sort them before assigning IDs and compile both in one manager. Keep manager-local node IDs internal. For optional solver checks, encode supported predicate relationships and check both directional differences. Report timeouts and incomplete translations as unresolved. A symbolic assignment may require further validation before it can serve as a concrete request.

Report the comparison scope, assumptions, evidence, source paths and both differences. If both differences are empty, the sets are equivalent. If exactly one is empty, the corresponding set is a strict subset when the other difference is proven nonempty. When both differences are nonempty, test the intersection to distinguish disjoint from overlapping sets. Use `UNKNOWN` when evidence is insufficient for the requested claim.

## 8. Implementation sequence and acceptance checks

1. Align the executable schema, PostgreSQL store, loader and setup instructions. Verify source round trips, rejection of invalid trees and isolation of edits to shared leaves.
2. Implement a small, versioned vocabulary and one end-to-end conversion between two providers. Test an exact mapping, a scope expansion and an unsupported condition. Reimport each emitted policy.
3. Implement bottom-up reduction and structural comparison. Test singleton chains, the complemented-sibling example, idempotence, source preservation and ordered rules.
4. Add decision composition and symbolic comparison. Test overlapping effects under both defaults, deny-only policies, reversed input order and differences in both directions.
5. Add predicate-aware reasoning where needed. Verify that unsupported translations and exhausted resource limits produce an explicit unresolved result.
