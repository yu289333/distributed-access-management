# Policy data design for Distributed Access Manager

## 1. What the policy structure must support

The [requirements](requirements.md) call for an enterprise to design, exchange and improve guardrails across its own components and those of cloud, SaaS and AI service providers. The [architecture diagram](architecture_codex.svg) shows where each party administers, decides and enforces access.

| Feature | What the data must preserve |
| --- | --- |
| Plan from a human task | Link each required identity, resource, network path and agent action to the component that can enforce it. Record gaps explicitly. |
| Import, edit and export | Preserve native text, format, grouping, order, effects and unknown fields so an administrator can edit one condition and rebuild a document. |
| Port between compatible components | Map principals, actions, resources and context within a stated scope. Identify unsupported rules and any permissions gained or lost. |
| Compare policies | Find tighter and broader regions symbolically without a sample request. Report structural edits and proven changes in access separately. |
| Distribute and decide | Support native configuration through component APIs and runtime authorization queries. Identify which policy and target apply in either path. |
| Interoperate across organizations | Keep the enterprise and service provider authorities distinct. Identify the issuer, audience, delegation scope and vocabulary used in an exchange. |
| Monitor and improve | Link each outcome to the policy actually enforced. Return suspected violations, anomalous successes and legitimate denials to human review. |

## 2. Proposed skeleton

Use the single **policy** table in [db/policy.sql](../db/policy.sql) for every operation and every set definition. A leaf stores its predicate inline. Each child points to its parent. A root identifies one tree. The same structure works for an entire policy or a subtree.

```text
Policy node
  identity      id, parent, child_position
  description   name, display_name, comment
  origin        provider, provider_detail
  operation     operator_onChildren  (proposed SQL column name)
  condition     condition_raw, condition_raw_type
                condition_json?, condition_cel?
  children      ordered list in memory, parent links in PostgreSQL
```

A simple policy grants reads under a bucket prefix and excludes a private subdirectory. The five rows below use illustrative IDs. Each leaf has the same operator field as a group.

| id | parent | child_position | name | operation | inline predicate |
| ---: | ---: | ---: | --- | --- | --- |
| 10 | NULL | NULL | Read public reports | AND | — |
| 11 | 10 | 0 | Allowed matches | ALLOW | — |
| 12 | 11 | 0 | Read reports | AND | GetObject under reports/ |
| 13 | 10 | 1 | Denied matches | DENY | — |
| 14 | 13 | 0 | Read private reports | AND | GetObject under reports/private/ |

The root computes `AND(ALLOW(12), DENY(14))`, meaning the set at row 12 minus the set at row 14. The numbers refer to rows, not literal request values. This example illustrates the proposed shorthand. The current Python validator accepts only AND, OR and NOT.

Keep three related objects outside the recursive node shape. These are proposed application contracts and can initially travel with an in-memory tree.

| Object | Reference and contents |
| --- | --- |
| Guardrail plan | Task ID, inventory snapshot, required controls, target bindings, tree roots and uncovered requirements |
| Policy snapshot | Owning authority, tenant, logical policy ID, revision, root ID, dialect, decision defaults, binding and mapping versions |
| Evidence | Input snapshots, target artifact, comparison results, activation receipts and events linked to the actual version |

The prototype can parse and store a tree without implementing these additional records. A shared SaaS deployment needs durable ownership and version tracking before it can safely serve multiple tenants.

## 3. Design considerations

- **Keep the source editable.** Preserve native ordering and source context. Build reduced, translated and compiled views from copies. Trace every derived predicate back to its source paths.
- **Separate policy meaning from delivery.** A single tree can produce a native rule bundle or support a policy decision point (PDP). A target profile states which route is possible for each component.
- **Preserve authority.** A provider controls its own resources. An enterprise approval alone cannot grant access to a provider resource. Keep local rules, received constraints and delegated decisions distinguishable.
- **Define the universe before comparing.** Complement depends on which requests, identities, resources and context are in scope. A shared vocabulary must also specify case, missing values, wildcards, types and units.
- **Keep provider behavior in adapters.** Share decoding, formatting, reduction and comparison. Let adapters describe native order, defaults, errors, side effects, obligations and unsupported constructs.
- **Evolve the schema as coding requires.** Inline definitions simplify loading and editing. Repeated predicates occupy separate rows. Add a discriminator, shared definition storage or version keys only when an implementation needs them.

## 4. Detailed tree and storage design

### Row interpretation

| Row shape | Meaning and validation |
| --- | --- |
| Predicate with no children | Read the predicate first. The default AND on a leaf never makes it universally true. |
| Group with children | Combine child sets. Raw group text can retain source context. A group cannot also carry a JSON or CEL predicate. |
| Unary NOT | Complement exactly one child within the declared universe. |
| Empty group without a predicate | In a derived expression, AND denotes the universe, OR and ALLOW denote the empty set, and DENY excludes nothing. |
| Childless row containing only raw source | Use the adapter's declared role to distinguish a native predicate from empty group context. If ambiguous, preserve the source and report unresolved semantics. |

The root can retain the full original document in `condition_raw`. Preserve original leaf fragments, including spelling and escaping, when available. For dictionary input, leave unavailable lexical fragments NULL. Use `condition_raw_type` for serialization such as JSON or CEL and `provider_detail` for dialect or namespace. A JSON member fragment may need decoding inside an object.

For example, the in-memory condition at row 12 has the following shape before database IDs are assigned.

```json
{
  "name": "Read reports",
  "provider": "AWS",
  "provider_detail": "arn:aws",
  "operator_onChildren": "AND",
  "child_position": 0,
  "condition_raw": "{\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::example/reports/*\"}",
  "condition_raw_type": "json",
  "condition_json": {
    "Action": "s3:GetObject",
    "Resource": "arn:aws:s3:::example/reports/*"
  },
  "condition_cel": null,
  "children": []
}
```

Validate raw and decoded forms against each other. Record whether CEL represents a source-value comparison or an executable request predicate, along with its translator and vocabulary versions in the derived view. For instance, `Effect == "Allow"` describes source metadata. Evaluating it as a request condition would require the caller to supply an effect. Keep unknown fields for export and flag gaps in their interpretation.

### Writing, loading and editing

1. Validate a single connected root per tree, no cycles or shared children, operator arity and predicate agreement. Preserve nonnegative sibling positions for ordered rules. Flag missing or duplicate positions when order affects meaning.
2. Insert parents before children in one transaction. Use the returned IDs for child links. Roll back the entire write if any insert fails.
3. Load descendants recursively and reconstruct ordered children. The current exporter exposes SQL `parent` as `parent_id`. A database ID can break ties for display but cannot recover lost first-match priority.
4. Edit a copy of an approved tree. Retain the old source snapshot, regenerate changed fragments and invalidate stale translations. Rebuild exports from the edited tree. Save the successor against its expected base revision to detect concurrent edits.

The parent foreign key alone permits cycles and cross-tree moves. Validate ownership for all descendants. Until tenant keys and isolation checks exist, use separate storage per tenant. A root ID by itself conveys no permission to read or modify the tree.

### Decision semantics

For matching allow regions A and deny regions B, preserve `ALLOW(A) = OR(A)` and `DENY(B) = NOT(OR(B))` in the grant expression. Keep the explicit denial region D available for later composition. With P equal to the union of allow matches and D equal to the union of deny matches, resolve each boundary before applying its default.

| Combination | Resolved permit | Resolved deny |
| --- | --- | --- |
| Deny overrides | P AND NOT(D) | D |
| Permit overrides | P | D AND NOT(P) |
| First applicable | Permit matches still undecided by earlier rules | Deny matches still undecided by earlier rules |

Apply the target filter to both regions. Default allow adds only the undecided region. Default deny adds nothing. A deny-only policy under default deny therefore grants nothing, while its explicit denial still constrains later grants. Preserve ordered boundaries and external dependencies. If the adapter cannot represent an error or obligation, return an unresolved result.

### Domain profiles

| Domain | Data needed to interpret a tree |
| --- | --- |
| IAM and applications | Identity and attachment scope, resource namespace, action, context, group membership and conflict rules. Azure role exclusions apply within their permission block. Governance effects such as audit describe outcomes. |
| Network and firewall | Target layer, direction, endpoints, protocol, ports, state, priority and default. Pin routing, address translation and topology assumptions. Track coverage for each of the six layers contemplated in the requirements, including application access. |
| AI services and agents | Initiating user, delegated workload or agent, model, tool, operation, data scope and delegation limits. Identify the gateway or service that can enforce each control. |

A task may require all three domains. For example, an agent summarizing reports needs a scoped read, a permitted network path and permission to call the selected model. The plan binds each control to its own target and records missing capabilities. An incomplete plan stays visible to the administrator.

## 5. Conversion, reduction and comparison

### Scoped conversion

A mapping records source and target dialects, component class, direction, vocabulary version, identity and resource correspondence, context assumptions and supporting evidence. Restrict automatic conversion to compatible component types. For each rule report whether the target is exact, broader, narrower, incomparable, unsupported or unknown. Preserve opaque leaves and their source paths.

For example, a target supporting only bucket-wide reads cannot express the reports prefix restriction above. Report possible reads outside the prefix and separately check whether the private exclusion survives. Emit the target, reimport it through its adapter and compare the resulting policy with the intended source under the same mapping. Recheck the entire decision because broadening a denial can narrow access.

### Reproducible reduction

Reduce a derived expression from the leaves up. Expand effect shorthands while retaining their provenance. Collapse singleton AND and OR, preserve unary complement, eliminate double complement and apply proven set identities. Never reorder first-match rules.

From a finite list of equivalent local candidates, exclude artificial regrouping and new outer negations that merely hide operands. Prefer fewer immediate children, then smaller depth, then the stable structural key. Sort commutative operands by that key. Orient rewrites consistently and bound work to prevent oscillation. Report incomplete reduction if limits are reached.

In the [requirements example](requirements261211.md#3-canonical-tree-ideas), `OR(NOT(A), NOT(B), C)` becomes `OR(NOT(AND(A, B)), C)`. The root loses one child even though depth increases. Check idempotence and source preservation. Distinct reduced shapes may still denote equal sets.

### Symbolic comparison

For source S and candidate T, compute additions as `T AND NOT(S)` and removals as `S AND NOT(T)` without requiring a sample request. Use shared typed predicate keys and a consistent universe. Compare explicit denials and other effects separately when relevant.

| Additions | Removals | Conclusion for T |
| --- | --- | --- |
| Proven empty | Proven empty | Equivalent within the declared scope |
| Proven empty | Proven nonempty | Strictly tighter |
| Proven nonempty | Proven empty | Strictly broader |
| Proven nonempty | Proven nonempty | Incomparable. Test intersection for overlap or disjointness. |
| Unresolved | Either, or vice versa | Report proven facts and leave the full relation unknown |

An independent-symbol assignment can describe an impossible request. Check feasibility against typed constraints before claiming a concrete difference. Record structural edits, evidence for each direction, assumptions, unresolved conditions and affected source paths. A timeout leaves the claim unresolved.

## 6. Enterprise and provider interoperability

The [diagram](architecture_codex.svg) shows two administrative domains. The enterprise policy administration point (PAP) may run in the DAM SaaS workspace. Each connected service provider can expose its roles through existing services or adapters. The following interfaces are proposed for DAM.

| Exchange | Information and behavior |
| --- | --- |
| Enterprise PAP ↔ provider PAP | Exchange capability profiles, supported control types, mapping scope and proposed policies. The receiving authority accepts, rejects or identifies losses. Each side approves the exact configuration it owns. |
| PAP → PDP | Publish an approved policy snapshot with target bindings, defaults, dependencies, validity and vocabulary version. |
| PAP or PDP → policy enforcement point (PEP) | Push supported rules through native APIs or allow a connector to pull desired state. Record acceptance, activation and observed configuration separately. |
| PEP ↔ PDP | Send a runtime authorization query and receive a decision with reason, expiry and policy version. The PEP enforces the result. |
| Enterprise PDP ↔ provider PDP | When agreed, send the minimum scoped context needed for a delegated check. Validate authority, audience, scope and expiry. A provider denial cannot be overridden by an enterprise permit. |
| Enterprise PEP ↔ provider PEP | An authorized workload calls the service. The provider checks the incoming request against its own controls and returns a result. |

For components that cannot receive native policy, use the runtime query path. A target profile describes both paths, including supported protocols and failure behavior. OAuth can authorize access to these APIs. Where supported, token introspection supplies token status and attributes. Define the policy decision payload separately from those token operations. See [OAuth 2.0](https://www.rfc-editor.org/rfc/rfc6749.html) and [token introspection](https://www.rfc-editor.org/rfc/rfc7662.html).

A decision query carries a correlation ID, caller, delegated actor, action, resource, relevant context and intended audience. A response identifies the deciding authority, permit, deny or indeterminate outcome, policy snapshot, obligations and expiry. When both parties must permit an operation, require both permits. Missing evidence or unavailable authorities produce an indeterminate result handled by the target's approved failure policy.

## 7. Release, monitoring and implementation

### Release and evidence records

Keep operational state outside the condition columns. The following records are future additions around the tree.

| Record | Contents |
| --- | --- |
| Approval and release | Reviewed roots, mappings, exact compiled artifacts, accepted exceptions, approver and immutable manifest |
| Target delivery | Target, activation sequence, artifact digest, desired, accepted, active and observed versions, retries and receipt |
| Event and finding | Source event ID, time, authority, enforced version, observed outcome, expected outcome, coverage, classification and evidence |
| Recommendation and audit | Findings, proposed successor, predicted access changes, disposition, actor and reason |

Compile before final approval. Publish through a transactional outbox and deduplicate deliveries by target and sequence. Reject stale activation and roll back by publishing a previous artifact at a new sequence. Show partial rollout until the affected targets confirm activation. Define last-known-good operation and expiry behavior per component.

Correlate late events with the actual enforced snapshot. Mark missing versions or context unknown. Distinguish violations from anomalous permitted activity and investigate legitimate denials. Share only agreed event fields across organizations. Recommendations go through the same comparison and approval process as other edits.

### Implementation order and acceptance checks

1. **Align persistence.** The enum in [policy.sql](../db/policy.sql) now quotes all five values correctly. The declaration `setOperator not null default 'AND'` still lacks a column name. Use `"operator_onChildren" setOperator NOT NULL DEFAULT 'AND'` to match [the writer](../src/postgres/store.py) and [loader](../src/postgres/export.py). Extend [tree validation and reduction](../src/tree.py) for ALLOW and DENY. Test the five-row example, raw-only leaves, sibling order and failed-write rollback.
2. **Verify adapters.** Keep native import and export in [provider modules](../src/providers/) and shared format work in [conditions](../src/conditions/). Check edited round trips, opaque conditions, deny-only composition, ordered rules and equivalent trees with different shapes.
3. **Connect authorities.** Add authenticated tenant and revision handling before shared use. Pilot an enterprise and an AI provider with one component using native distribution and another querying its PDP. Test unsupported mappings, stale decisions and conflicting permits.
4. **Close the feedback loop.** Test duplicate notifications, partial activation, rollback and late events. Verify that recommendations change active policy only after review and publication.
