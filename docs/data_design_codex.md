# Distributed Access Manager: architecture and data design proposal

**Status:** Proposed target design for branch `design-20261128`. The governing
requirements are [requirements.md](requirements.md); the linked
[earlier requirements](requirements261211.md) supply the reduction example.
The current storage baseline is [db/policy.sql](../db/policy.sql): one `policy`
table stores operation nodes and inline set-definition leaves alike. Separate
node-kind or set-definition tables are not prerequisites. The schema may evolve
for coding practicality; future extensions below are proposals, not existing
columns. The companion [architecture_codex.svg](architecture_codex.svg) shows component boundaries,
release delivery, and the monitoring feedback loop. This proposal supersedes
the previous conversion-only design in this file. It does not implement or
deploy the proposed services.

## 1. Scope and architectural decisions

DAM is a multi-tenant SaaS control plane for authoring, importing, comparing,
converting, distributing, and improving security guardrails. Enterprise-local
decision and enforcement components continue operating from their last accepted
release when the SaaS control plane is unavailable.

1. **PAP owns the lifecycle.** A policy administration point turns task intent
   into a reviewable guardrail plan using enterprise inventory, identity and
   resource mappings, and target capabilities. Generated plans are drafts.
2. **One source tree; separate derived views.** An editable, versioned tree
   preserves original predicates, ordering, effects, and source provenance.
   Mapping, reduction, comparison, and target compilation produce linked artifacts
   without rewriting that source revision.
3. **Shared syntax is not shared meaning.** Set operators are common; request
   attributes, evaluation behavior, and the scope of each vocabulary mapping are
   explicit. CEL is an optional typed predicate representation, not evidence that
   two provider constructs mean the same thing.
4. **Domain adapters retain execution semantics.** IAM policies, ordered firewall
   rules, and agent/tool guardrails share infrastructure, but do not share one
   universal rule-combining algorithm.
5. **Publish immutable releases.** Reviewed tree snapshots compile into target-specific
   bundles for approval. Delivery, target acceptance, activation, and observed configuration
   are distinct states. Push and pull use the same manifest contract.
6. **Monitoring proposes changes.** Runtime evidence creates findings and candidate
   revisions. It never changes active guardrails directly.

Start with a modular application, PostgreSQL, and background workers using a
transactional outbox. Modules have versioned contracts so delivery and telemetry
can later scale separately. Do not require a separate microservice for every box
in the diagram.

## 2. Requirements coverage

| Requirement | Owning modules | Persisted result / acceptance evidence |
| --- | --- | --- |
| Design guardrails from a human task | PAP, inventory resolver, planning adapters | Task intent, affected targets, assumptions, candidate revisions, unresolved requirements |
| Import and port existing guardrails | Provider/domain adapters, mapping registry, compiler | Source revision, capability report, emitted target, reimport comparison |
| Admin improvement and tighter/broader comparison | PAP editor, comparison service | New revision, two directional differences, source paths and evidence |
| Active/passive distribution to PDPs and PEPs | Release service, connectors, local PDP | Approved manifest, deliveries, activation receipts, observed target versions |
| Monitor events against guardrails | Telemetry ingress, revision resolver, monitor | Version-linked events, expected vs observed outcomes, drift and coverage findings |
| Improve guardrails through monitoring | Recommendation workflow, PAP | Evidence-linked draft, impact comparison, disposition and approval |
| Modular interoperability | Contract registry and adapters | Versioned APIs, supported constructs and conformance fixtures |
| Tree/set representation and source preservation | Tree core, condition layer, snapshot store | Uniform policy rows in memory and storage; original inline leaf text and format |
| Deterministic bottom-up reduction and symbolic comparison | Analysis core | Reproducible derived tree and a comparison result scoped to a declared universe |

## 3. Components and end-to-end flow

### SaaS control plane

| Module | Responsibility | Contract boundary |
| --- | --- | --- |
| Identity and tenant context | Authenticate callers and connectors; authorize tenant/resource operations | Trusted tenant context, service identity, permissions |
| Inventory and context registry | Record users, workloads, agents, tools, resources, network paths, and target capabilities | Versioned inventory snapshot; unresolved references are explicit |
| PAP workspace | Import, edit, plan from task intent, review differences, approve and publish | Expected revision on edits; approval names exact artifacts |
| Provider/domain adapters | Parse native policies; describe effects, order, defaults, errors; emit supported native constructs | Source tree, diagnostics, capability profile and version |
| Condition and vocabulary layer | Decode source formats; map typed attributes; translate supported predicates | Mapping scope, vocabulary version, translation status and evidence |
| Tree and analysis core | Validate, reduce pure expressions, compile decisions, compare symbolically | Source-to-derived links; no request sample is required for set comparison |
| Target compiler | Allocate rules to targets, check quotas/order/capabilities, reimport emitted policy | Artifact per target and fidelity report; unresolved gaps remain visible |
| Revision and artifact store | Retain immutable revisions, mappings, derived views, reports and audit history | Tenant-scoped identifiers and immutable provenance |
| Release and reconciliation | Publish manifests, dispatch/poll bundles, retry, detect drift and reconcile | Desired vs accepted vs active vs observed state |
| Telemetry and recommendations | Correlate events with active revisions; detect anomalies; create proposed edits | Findings reference evidence and revisions; proposals return to PAP |

Provider-specific CEL semantics remain with the provider/domain adapters. Shared
JSON/CEL formatting and source decoding remain provider-independent. For example,
serializing an AWS `Effect` field as `Effect == "Allow"` may describe source data,
but does not test whether a request is allowed. The semantic compiler must tag
that field as outcome metadata instead of admitting it as a request predicate.

### Enterprise execution plane

- A connector retrieves bundles or accepts pushed notifications, authenticates
  their source, validates target applicability, and returns receipts.
- A local PDP may consume the neutral compiled contract and answer decision
  requests. A native cloud IAM engine or firewall may instead perform its own
  decisions from an exported bundle. DAM does not require an extra PDP hop for
  every native target.
- A PEP enforces a decision or native configuration. PEP adapters include cloud
  IAM, workload applications, host/network controls, and AI model/tool gateways.
- PDP/PEP events report the release and artifact actually used. Local buffering
  preserves evidence through temporary connectivity loss.

### Three workflows

**Task to guardrails:** task intent -> inventory snapshot -> target-specific
requirements -> candidate policies -> shared-vocabulary validation -> admin
review -> approved release. Missing identity, resource, network-path or tool
scope blocks completion of that part of the plan rather than becoming `*`.

**Import to port:** native input -> source tree -> mapping -> derived set/decision
representation -> target compiler -> reimport -> comparison report -> approval.
Same-provider export rebuilds from the editable tree; it must not blindly reuse
a root source blob after leaf edits.

**Runtime to improvement:** versioned event -> active-release correlation ->
expected/observed comparison -> finding -> candidate revision -> review and
release. A legitimate denied request is evidence to investigate, not automatic
authorization to broaden access.

## 4. Policy semantics across IAM, network, and agent controls

### Uniform policy rows and semantic roles

The source tree follows `db/policy.sql`: every operation or condition is a row
in `policy`, linked to its parent. A leaf keeps its set definition directly in
its condition columns. It is still a policy node with an operator value; a
separate leaf table, definition ID or persisted node-kind discriminator is not
required. These are interpretation roles, not new SQL node types:

| Role in the tree | Representation in the current table | Interpretation |
| --- | --- | --- |
| Set-definition leaf | A row with its predicate in `condition_raw`, optional `condition_json` and/or `condition_cel`, with no children | Defines a set; its operator is not applied to an empty child list before reading the predicate |
| Operation group | A row whose children refer to it through `parent` | AND intersects child sets; OR unions; unary NOT complements |
| Allow shorthand | An operation row with `ALLOW` | Same union as OR; retain its source effect when composing decision policies |
| Deny shorthand | An operation row with `DENY` | Excludes the union of its children: NOT-OR; retain explicit-deny provenance |
| Source context | Root/group source text and provider-specific fields decoded by an adapter | Preserves document/rule metadata; not an extra request predicate |

`ALLOW` and `DENY` are intended values in the new SQL enum; see the syntax and
runtime alignment notes in section 8. The examples use the current Python API
name `operator_onChildren` for the operator field, pending a matching SQL column
name. No new persisted `kind`, `effect` or `combining_algorithm` field is assumed.
Provider adapters derive rule effects, ordering and combination context from
source structure and `ALLOW`/`DENY` groups. Analysis may carry richer semantic
annotations in memory or versioned sidecar artifacts. If required context cannot
be recovered, comparison/export is unresolved rather than guessed.

Keep source `Allow` and `Deny` labels as allowed shorthands, as requested:
`Allow(X1, ..., Xn)` expands to a union; a deny exclusion expands to
`NOT(OR(X1, ..., Xn))` in a grant expression. Preserve the effect tag separately
when compiling decision policies. A complement inside an allow rule and an
explicit deny must remain distinguishable for subsequent composition.

For a deny-overrides decision boundary, let `P` be matching permit regions and
`D` matching explicit-deny regions. Resolve to disjoint regions:

```text
permit = P AND NOT(D)
deny   = D
undecided = U AND NOT(permit OR deny)
```

With default deny, effective permits are `permit`. With default allow, effective
permits are `permit OR undecided`; an explicit deny remains denied. A deny-only
policy under default deny grants nothing, but its explicit denial set must still
be retained when combining it with another policy. Apply defaults once at the
declared decision boundary, not at every nested combiner.

For permit-overrides use `permit = P`, `deny = D AND NOT(P)`. First-applicable
consumes the first child's resolved regions, then evaluates later children only
in the still-undecided region. Targets filter both resolved outcomes. If an
adapter cannot model errors, obligations, dependencies or provider precedence
faithfully, the compiler reports that limitation instead of forcing two-valued
semantics. `NOT` always names its complement universe and missing-value rules.

### Network and AI domains

The requirement's coverage across six network/application layers becomes a
versioned **layer capability registry**, not an assumption that every target
supports every layer. Example attributes include endpoint identity, source and
destination address, protocol, source/destination port, direction, connection
state, host/service, application action, resource, tool, and execution context.
Mark unavailable dimensions explicitly and retain each target's layer taxonomy.

Ordered first-match rules, stateful return traffic, address translation, routing
and topology can change the meaning of a firewall rule set. A network comparison
must pin those assumptions or classify the result as unresolved. Compare whole
flows and target execution semantics; do not simply intersect all firewall and
IAM JSON leaves and call the result end-to-end reachability.

Agent/model policies identify the requesting human or workload, delegated agent,
tool/model operation, resource/data scope, purpose, and delegation context.
Adapters declare which attributes a gateway can enforce. A model instruction
alone is not recorded as an enforced access control. Actual role assignments,
membership snapshots and attachment scopes belong to policy bindings; a role's
assignable scopes describe where assignment is possible, not an actual grant.

Azure Policy `audit`, `modify` or deployment effects are outcome/action metadata,
not permit/deny predicates. Preserve these effects and parameters in the source and adapter-defined tree
rows; classify them as outcome metadata in the derived analysis context. Compare
applicability and effect differences separately from access grants.

## 5. Shared vocabulary, reduction and comparison

### Vocabulary and predicate provenance

Every mapped predicate references a vocabulary version, request universe,
dimension, typed attribute names, and mapping version. Record scope limits such
as a tenant's identity mapping, resource namespace, time interval, region,
network inventory snapshot and target product/version.

Retain `condition_raw` and `condition_raw_type` for original source text.
`condition_json` is optional decoded JSON, and `condition_cel` is an optional
translation. Raw format (`json`, `cel`, registered future formats) is separate
from language/dialect (`aws.iam`, Azure RBAC, packet filter, etc.). Dict-only
input has no original lexical leaf fragment: leave that raw fragment NULL.
Root payload and JSON paths still identify its origin.

Represent translation as `EXACT`, `BROADER`, `NARROWER`, `INCOMPARABLE`,
`UNSUPPORTED`, or `UNKNOWN`, relative to the source within its recorded scope.
Also record whether a CEL string is executable against the declared vocabulary,
merely a source-value comparison, or an untranslated native expression. Unsupported
conditions remain opaque leaves. They do not become `true`, `false` or a guessed
equivalent predicate.

Predicate lookup keys include vocabulary/universe version, dimension, typed
normalized meaning and mapping scope. Native opaque keys additionally include
provider, dialect, field context and raw format. Content hashes accelerate
lookup; verify the full keys and never deduplicate across tenants implicitly.

### Deterministic reduction

Reduce a derived **pure set expression** bottom-up, never an ordered source rule
list or effect/obligation metadata. Collapse `AND(X)` and `OR(X)` to `X`, preserve
unary NOT, eliminate double complement, flatten identical associative operators,
remove duplicates, fold constants and apply proven absorption rules.

Use a versioned, finite local rewrite list. To implement the requirements'
child-count preference safely, reject artificial same-operator regrouping and
introducing an outer NOT solely to hide children. For the remaining candidates,
prefer fewer operator nodes, then fewer immediate children, then smaller depth,
then a stable structural key. This operator-count guard is a proposed refinement
of the earlier preference, avoiding expansions created only to win child count.

```text
OR(NOT(A), NOT(B), C)
  -> OR(NOT(AND(A, B)), C)
```

Both candidates have three operators; the second has two root children instead
of three, so it wins even though its depth increases. Sort commutative operands
by stable predicate/structural keys. Accept only a strictly improving candidate
under the versioned ranking; bound work and report `LIMIT_REACHED` if needed.
Test deterministic ordering and idempotence. A reduced tree is reproducible
under these rules; it is not a universal unique form for all equivalent policies.

### Comparison and conversion evidence

Compare without a sample request. For source set `S` and target set `T` in the
same declared universe, compute:

```text
added   = T AND NOT(S)
removed = S AND NOT(T)
```

Report structural changes separately from semantic claims. Symbolic comparison
treats opaque predicates as symbols; predicate-aware reasoning may add supported
relationships, for example `amount < 100` implies `amount < 500` for the same
typed attribute and unit. Optional decision-diagram or constraint backends use
shared predicate identities and explicit resource limits. A nonempty symbolic
assignment is not necessarily a realizable request; validate feasibility before
calling it an access witness. Exhausted limits and incomplete translations are
unresolved results, not equivalence.

The report contains the two directional differences, each difference's evidence
state (`EMPTY_PROVEN`, `NONEMPTY_PROVEN`, `UNRESOLVED`), explicit-denial differences,
effect changes, assumptions, mapping versions, unsupported constructs, and links
to source paths. Declare equivalence only when both relevant differences are
proven empty under a matching scope. Prove nonemptiness before declaring strict
subset/superset. Distinguish overlap from disjointness with an intersection check.
The administrator may explicitly accept an approximation for a named target;
an unresolved mandatory guardrail cannot be silently published as exact.

Reimport each emitted target and compare its meaning against the intended target
artifact. Leaf-local broadening does not establish whole-policy broadening: a
broader deny can reduce effective access. Provider round-trip checks, semantic
checks and target read-back checks are distinct evidence types.

## 6. Data model: simple tree first, lifecycle extensions later

### Current storage contract: one `policy` table

[db/policy.sql](../db/policy.sql) is the intended baseline, superseding
[policy_1.sql](../db/policy_1.sql)'s separate set-definition draft. The current
file describes this uniform adjacency-list model (with the DDL issues noted in
section 8):

| Column / intended field | Purpose | Node use |
| --- | --- | --- |
| `id` | Database-generated row identity | Every node, including leaves |
| `parent` | Nullable reference to `policy(id)` | NULL identifies a root; otherwise points to the containing operation |
| `name`, `display_name`, `comment` | Labels and explanatory text | Groups and leaves |
| `provider`, `provider_detail` | Source language and dialect | Groups and leaves; does not declare serialization format |
| Operator field, type `setOperator` | Intended enum OR / AND / NOT / ALLOW / DENY; default AND | Every row, including leaves; SQL column name is currently missing |
| `condition_raw` | Original condition fragment, or root/group source context | Leaf predicate text; group text is context, not an extra operand |
| `condition_raw_type` | Format such as json or cel | Required when raw leaf text is interpreted; do not infer from provider |
| `condition_json` | Optional decoded JSON expression (`jsonb`) | Stored inline on the condition row |
| `condition_cel` | Optional CEL expression for the same condition | Stored inline; translator/vocabulary semantics are supplied by analysis context |
| `child_position` | Nonnegative position among siblings | Groups and leaves; preserve source order independently of reduction order |

No separate `set_definition`, `policy_node`, or `policy_revision` table is needed
to store the source tree. Leaf predicates are not shared by database reference:
repeated conditions have separate row occurrences. A derived analysis cache may
intern equal predicates without changing this authoritative row structure.

The operator combines children when a row is a group. When a row is a condition
leaf, interpret the predicate first; an AND value on that row does not turn the
leaf into an empty intersection. Keep conditions on leaves and child operations
on groups. Retain root/group raw text as source context without making that text
an additional predicate. In pure derived expressions, an empty AND is universal,
an empty OR/ALLOW is empty, and an empty DENY excludes nothing.

There is a practical ambiguity for a raw-only row without children: its raw text
could be a native set definition or an empty source-group context. The adapter's
source/dialect contract must identify which is intended. Do not decide from the
presence of `condition_raw` alone. A future node-role or explicit constant field
may resolve this if needed; it is not added to this baseline proposal.

### In-memory tree and example

An in-memory node has the same fields as one stored row, plus `children`.
`id` and `parent` may be absent before insertion and are generated/linked by the
writer. The loader restores `children` from parent links, ordered by
`child_position`. This proposed ALLOW/DENY example illustrates the intended
contract after operator naming and runtime support are aligned:

```json
{
  "name": "Example access policy",
  "provider": "AWS",
  "provider_detail": "arn:aws",
  "operator_onChildren": "AND",
  "children": [
    {
      "name": "Allowed matches",
      "provider": "AWS",
      "provider_detail": "arn:aws",
      "operator_onChildren": "ALLOW",
      "child_position": 0,
      "children": [
        {
          "name": "Read example objects",
          "provider": "AWS",
          "provider_detail": "arn:aws",
          "operator_onChildren": "AND",
          "child_position": 0,
          "condition_raw": "{\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::example/*\"}",
          "condition_raw_type": "json",
          "condition_json": {
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::example/*"
          },
          "condition_cel": null,
          "children": []
        }
      ]
    },
    {
      "name": "Explicitly denied matches",
      "provider": "AWS",
      "provider_detail": "arn:aws",
      "operator_onChildren": "DENY",
      "child_position": 1,
      "children": [
        {
          "name": "Read private objects",
          "provider": "AWS",
          "provider_detail": "arn:aws",
          "operator_onChildren": "AND",
          "child_position": 0,
          "condition_raw": "{\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::example/private/*\"}",
          "condition_raw_type": "json",
          "condition_json": {
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::example/private/*"
          },
          "condition_cel": null,
          "children": []
        }
      ]
    }
  ]
}
```

This is five rows: one AND root, ALLOW and DENY groups, and two inline condition
leaves. Its grant expression is `OR(read-example) AND NOT(OR(read-private))`.
The operator column remains present on both leaves. Complete native source is
retained at the root when available; omitted nullable columns are NULL. No
`kind`, external definition dictionary or definition join is required.

### Integrity and editing with the simple schema

The current DDL provides a primary key, parent foreign key, and nonnegative
child-position check. It does not by itself enforce tree validity, one ownership
boundary per tree, sibling-position uniqueness, tenant isolation, revisions,
operator arity or predicate agreement. The writer must validate those properties
within its supported scope, then insert the whole tree in one transaction.

Require one root per imported tree, no cycles or shared child occurrences,
reachable nodes, deterministic source positions and unary NOT. ALLOW/DENY accept
multiple child set definitions like OR. Reject predicates mixed with child
operations, except raw group source context. Validate raw/JSON agreement and
translation provenance; leaf edits update or invalidate derived CEL without
losing the original source evidence.

For the prototype, use a database/schema isolated to one tenant and retain an
approved tree as a snapshot; edits can copy a tree to new row IDs. The root ID
identifies that snapshot, not a built-in revision or tenant. Published snapshots
are immutable by application convention, not by this DDL. Save copy-on-edit and
record the root/version mapping atomically if lifecycle metadata is introduced.
Cross-tree reparenting must be rejected by the application, since the parent
foreign key alone permits it. Row IDs and root IDs must never be treated as
cross-tenant authorization.

### Proposed lifecycle metadata outside the node table

The SaaS capabilities require lifecycle state that the current tree table does
not contain. Add it incrementally as sidecar records or services referencing a
root snapshot; do not force it into `condition_json`, `comment`, or a new leaf
table. The following are future logical entities, not existing SQL tables:

| Proposed entity | Important fields and responsibility |
| --- | --- |
| Tenant/identity context | Tenant, authenticated actor, service identity and authorized operations |
| Task intent and guardrail plan | Human goal, inventory snapshot, constraints, targets, candidate root snapshots and coverage gaps |
| Managed target and inventory snapshot | Target/domain/dialect, connector, capabilities, entities and relationships used in planning |
| Snapshot/revision record | Tenant, logical policy, version/base version, root row ID, source/context references and lifecycle state |
| Policy binding | Root snapshot, attachment/assignment scope, target and identity bindings; distinguish actual grants from assignable scopes |
| Vocabulary/mapping version | Typed names, translation scope/preconditions, evidence and implementation version |
| Derived artifact / comparison report | Root snapshots, mapping/reducer/compiler versions, universe, source-row links, evidence and resource limits |
| Approval and release | Exact snapshots/artifacts, approver, accepted exceptions, manifest and rollout policy |
| Release target / delivery attempt | Desired activation sequence, accepted/active/observed versions, retry and diagnostic |
| Transactional outbox | Aggregate, event sequence/version, payload and dispatch state; atomically linked to publication |
| Access event / finding / recommendation | Actual release, event context, expected vs observed results, evidence and proposed successor snapshot |
| Audit record | Actor, operation, snapshot/artifact, reason and time |

Once shared SaaS storage is introduced, establish tenant ownership in these
records and enforce it across every root and descendant access. Shared-table
multi-tenancy needs a reviewed schema/authorization extension, such as tenant
keys on nodes and composite references; it is not already supplied by
`policy.sql`. Use expected revision checks for concurrent editing once revision
records exist. Keep larger payloads/events in tenant-scoped storage when needed,
with version references, region/retention rules and sensitive-content controls.

A later coding-driven schema may introduce node-role fields, document/revision
ownership, explicit effect/default metadata, or split set definitions if reuse
makes that worthwhile. Choose those changes only against concrete implementation
needs, with store/loader/adapter compatibility tests. This proposal retains
inline leaves and a uniform policy row as the present design.

## 7. Release, delivery and monitoring contracts

### Publication and reconciliation

The following proposed lifecycle is managed outside the current `policy` row
contract, using immutable root snapshots plus future revision/release records:

```text
DRAFT -> REVIEWED -> COMPILED -> APPROVED -> STAGED -> ACTIVATING -> ACTIVE
                                               \-> FAILED / PARTIAL
```

Review confirms the intended source revisions and plan. Compilation produces
target artifacts and evidence. Deployment approval then covers those exact
artifacts, source revisions, mapping versions, plan scope and accepted fidelity
exceptions; a changed artifact or material assumption requires renewed approval
before activation.
Multi-target release status aggregates per-target states; an asynchronous rollout
is not a globally atomic commit across cloud providers.

The manifest contains contract version, tenant, release ID, target, target-local
activation sequence, source revisions, vocabulary/mapping/compiler versions,
artifact digest, capabilities, validity window, desired activation time and
behavior on expiry. Bundle delivery uses authenticated channels and integrity
verification through established platform mechanisms. Keep connector credentials
in the deployment's secret manager.

Push notifies `bundle.available`; pull reads the same desired manifest and obtains
the bundle by immutable artifact ID. Delivery is at least once: targets deduplicate
by tenant/target/sequence/artifact, acknowledge stages separately, and reject
stale activation sequences. A rollback publishes the old artifact in a **new**
activation sequence, retaining a complete rollout record. A receipt includes
target identity, artifact, active sequence, timestamp and error details.

Reconcilers compare desired state with provider read-back and target receipts.
Surface missing capabilities, quota/order problems, drift, and unreachable
targets. Keep the last accepted policy available locally. Expiry and fail-open/
fail-closed behavior are approved per target and domain, not inferred from SaaS
availability. Support staged cohorts and explicit stop/rollback conditions.

### Monitoring and learning

Resolve the release actually used, including old revisions during rollout. If an
event lacks a trustworthy version or required request attributes, mark expected
outcome `UNKNOWN`; do not evaluate it against whichever policy is newest.

Classify evidence as expected allow/deny, unexpected permit, unexpected deny,
configuration drift, insufficient context, or statistical anomaly. A permitted
event can be anomalous without violating a guardrail; a denied event can be an
attack or a legitimate activity. Correlation and investigation determine the
recommended change.

Recommendation records include input event range, sample/coverage limits,
inventory and policy versions, proposed edits, resulting additions/removals and
explanation. The PAP review loop handles acceptance, rejection and expiry.
Publish no automatic broadening based solely on observed successful activity.

### Interoperability and SaaS boundaries

Version the tree envelope, capability profile, comparison result, bundle manifest
and telemetry envelope independently. APIs expose import/export, revision edit,
compare, plan, approve, release, desired-state pull, receipt and event ingestion.
Use pagination, explicit content types, idempotency keys and structured errors
with tenant-scoped source paths. Unknown contract versions are rejected.

Derive tenant identity from authenticated context rather than request JSON.
For the prototype, isolate databases/schemas per tenant. For a future shared
SaaS store, add and validate ownership keys, composite references, row-level
isolation and tenant-scoped worker/connector contexts before admitting tenants. Isolate event/object-store paths,
cache keys and predicate registries as well as database rows. Audits distinguish
the human requester, planning service, approver and distributing connector.

## 8. Fit with this branch and implementation sequence

The current implementation is a policy parsing/emission prototype, not this SaaS
architecture. The diagram denotes the target design; existing packages are
reused only after their contracts and semantics are aligned.

| Current component | Proposed role / required change |
| --- | --- |
| `src/providers/aws/`, `azure/`, `gcp/` | Keep provider parsing/emission; add capability/semantic profiles and typed effects; preserve source paths and unknown fields |
| `src/document.py`, `src/conditions/` | Reuse source-format machinery; distinguish source-value CEL from executable request predicates and version all translations |
| `src/tree.py` | Keep uniform row-shaped nodes with inline leaves; support ALLOW/DENY shorthands, preserve source roles and reduce only derived expressions |
| `src/postgres/` | Keep one-row-per-node inserts/loads; align the operator column and enum with SQL; add root-snapshot lifecycle metadata only when needed |
| `src/cli.py`, `src/server.py` | Preserve local tooling; add authenticated PAP APIs, revision concurrency and lifecycle operations |
| No equivalent yet | Inventory/task planning, network and agent adapters, release reconciler, local PDP contract, telemetry and recommendation workflows |

**Schema baseline:** `db/policy.sql` now exists and is the intended simple-table
reference. `db/policy_1.sql` remains an alternative draft, not the chosen storage
model. Two transcription issues in the supplied file currently prevent execution:
the ALLOW enum literal starts with a double quote and ends with a single quote,
and `setOperator not null default 'AND'` supplies a type but no column name.

Before executable schema validation, repair the enum quoting and select an
operator column name. To match the current Python store/loader, the intended
column declaration would be `"operator_onChildren" setOperator NOT NULL DEFAULT
'AND'`. This is a documented alignment recommendation, not a schema change in
this update. The Python operator validator currently accepts only AND/OR/NOT;
ALLOW/DENY parsing, reduction and persistence support must be aligned as well.
No database validity or completed SaaS ownership/revision support is claimed.

For disposable development databases, recreation is acceptable; retained data
needs a separately reviewed migration/export plan if the schema later changes.

### Incremental delivery

1. **Foundation:** correct the DDL transcription issues and align uniform
   policy rows, inline leaf fields and ALLOW/DENY support across SQL/tree/store/
   loader. Verify source round trips and snapshot editing. Keep the CLI functional;
   add ownership/revision sidecars before a tenant-authenticated PAP release flow.
2. **Analysis:** version vocabulary and scoped mappings; implement deterministic
   reduction and symbolic comparison with explicit unknowns. Deliver one exact
   cross-provider conversion with target reimport evidence.
3. **Task planning:** add inventory snapshots, target capabilities and guardrail
   plans. Start with one IAM target plus one ordered network adapter and one
   agent/tool gateway; measure coverage instead of claiming all-layer support.
4. **Distribution:** implement approvals, manifest/outbox delivery, push/pull,
   activation receipts, offline behavior, drift detection and rollback.
5. **Monitoring:** ingest versioned events, create findings and recommendations,
   and route proposed changes through the same PAP comparison/release flow.

### Acceptance scenarios

- Round-trip every supported native source and ordered rule list; preserve raw
  lexical fragments, effects and unknown metadata through store/load/edit/export.
- Reject cyclic trees, cross-tree reparenting, invalid arity and partial writes.
  Editing a leaf in a copied snapshot leaves the original row tree unchanged.
  With future ownership/revision metadata, additionally reject cross-tenant
  references and stale saves.
- Verify the complemented-sibling reduction example, singleton chains,
  idempotence and deterministic operand ordering without changing source trees.
- Compare differently shaped equal sets without request samples; verify exact,
  broader, narrower and unresolved conversions with evidence in both directions.
- Preserve deny-only restrictions, defaults and first-match order; do not treat
  Azure exclusions or governance outcome metadata as global access denials.
- Show that an unsupported mandatory network or tool capability leaves a plan
  incomplete; a source-value CEL comparison cannot satisfy a request predicate.
- Retry and reorder bundle notifications without duplicate activation; a target
  rejects stale sequences, accepts rollback at a new sequence, and reports drift.
- A partial multi-target rollout stays partial until receipts/read-back establish
  coverage. Test SaaS outage and approved expiry behavior at the execution plane.
- Correlate late events to their actual old revision, mark missing context unknown,
  and require review before a recommendation changes a released guardrail.

Open decisions for implementation are the first network/agent targets, exact
identity/resource vocabulary scope, which execution targets need a local PDP,
telemetry volume/retention needs and target-specific approval policies. These
choices affect adapters and rollout profiles, not the common source-tree,
snapshot, proposed release and evidence contracts above.
