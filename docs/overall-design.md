# Overall design: semantic conversion core and its two loops

Status: proposal. This document fixes the shape of the system after the DAM
scope expansion: semantic conversion is the core, and distribution and
monitoring are the two loops that make the conversion useful in production.

Related documents:

- [requirements.md](requirements.md) - DAM goals and use cases;
- [data_design_codex.md](data_design_codex.md) - current architecture and data
  design; it supersedes the earlier conversion-only design;
- [data_design_gemini.md](data_design_gemini.md) - dual-layer IR and ROBDD
  rationale, retained as a design alternative;
- [risk/README.md](risk/README.md) - static scan, semantic diff, cross-cloud
  audit.

## 1. Scope and position

The system has one central problem and two loops:

```
Core:
  multi-cloud semantic conversion
    source policy -> shared meaning -> target policy
    plus an explicit report of what was preserved, widened, narrowed or lost

Loop 1:
  complete policy distribution
    approved revision -> policy bundle -> target environment
    -> activation receipt -> observed state -> drift -> reconcile

Loop 2:
  monitoring and improvement
    audit events -> compliance + reasonableness -> JEV
    -> human review -> candidate revision -> conversion -> distribution
```

Intent and PAP are the upstream authoring path. They produce revisions; they do
not replace the conversion core. Sync is a distribution-loop function, not a
separate semantic model.

The first version is offline/batch. No provider API or JEV API is required.

## 2. Design principles

1. **Convert meaning, not syntax.** The target must denote the same set of
   requests under a declared vocabulary and request universe. Action-name
   equality is not permission equality.
2. **Core first.** Semantic mapping, structural semantics, proof and the
   conversion report are the core. Distribution and monitoring consume that
   core; they must not invent a second semantics.
3. **Layer 1 preserves; Layer 2 proves.** The editable tree is the source of
   truth. The semantic IR is derived and rebuildable.
4. **A complete policy is a bundle, not one JSON file.** It includes policy,
   attachments/bindings, identity/resource references, scope, ordering, defaults,
   obligations and any target-specific artifacts.
5. **Agent proposes, human decides.** Reviews and monitoring produce evidence,
   diffs, findings and candidate revisions. Nothing auto-applies or auto-closes.
6. **Unknown is a first-class value.** Missing mappings, unsupported conditions,
   incomplete bundles and unproved comparisons remain visible.
7. **Evidence before conclusion.** Every comparison, report and verdict carries
   provenance, confidence, assumptions and versions.
8. **Deterministic where it matters.** Given the same revisions, vocabulary,
   atom order and compiler version, the proof and report are reproducible.
9. **No API dependency.** JSON files, database tables and batch jobs are the
   first integration surface.

## 3. System map

```mermaid
flowchart LR
    subgraph Sources
        SP[Source policies<br/>AWS / Azure / GCP / network / AI]
        IN[Intent inputs<br/>NL / documents / samples]
        AU[Audit logs]
    end

    subgraph Core[Semantic conversion core]
        L1[Layer 1<br/>editable source tree]
        MAP[Vocabulary + mapping<br/>request universe]
        SEM[Structural semantics<br/>AND/OR/NOT · ALLOW/DENY · combining]
        L2[Layer 2<br/>AtomRegistry + allow/deny + BDD/SMT]
        REP[Conversion report<br/>exact/broader/narrower/unsupported/unknown]
        L1 --> MAP --> L2
        MAP --> SEM --> L2
        L2 --> REP
    end

    subgraph Dist[Distribution loop]
        REL[Release / sync / reconcile]
        ENV[Target environments<br/>IAM · network · AI · PDP/PEP]
        OBS[Observed state<br/>reimport + drift]
    end

    subgraph Mono[Monitoring loop]
        JEV[JEV decision<br/>multi-valued + confidence]
        HR[Human triage]
        CAND[Candidate revision]
    end

    SP --> L1
    IN --> PAP[PAP / intent review]
    PAP --> L1
    REP --> REL
    L1 --> REL
    REL --> ENV --> OBS
    OBS --> REL
    ENV --> AU
    AU --> JEV
    L2 --> JEV
    IN --> JEV
    JEV --> HR --> CAND --> PAP
```

## 4. Shared representations

### 4.1 Layer 1: editable tree

The current storage baseline is the simple `policy` table in
[db/policy.sql](../db/policy.sql): one row per node, with leaf predicates inline
and children linked by `parent`.

- operation groups carry `AND`, `OR`, `NOT`, and `ALLOW`/`DENY` shorthand;
- leaves keep `condition_raw`, `condition_raw_type`, `condition_json` and
  `condition_cel` inline;
- `child_position` preserves source order;
- root/group raw text preserves source context;
- no separate `set_definition`, `policy_node` or `policy_revision` table is
  required for the source tree.

`ALLOW(X1..Xn)` expands to a union; `DENY(X1..Xn)` expands to a NOT-OR
exclusion. The effect tag stays available when composing decision policies: a
deny-only policy grants nothing under default deny, but its explicit denial set
must survive composition with later grants.

The earlier three-table proposal in `data_design_gemini.md` is an alternative
and history, not the current baseline.

### 4.2 Layer 2: semantic IR

Layer 2 is derived from Layer 1:

- `AtomRegistry` assigns stable identities to predicates, with dimension and
  normalized vocabulary;
- `(allow, deny)` keeps permit and explicit-deny regions separate;
- a fixed atom order compiles the Boolean structure to a reduced ordered BDD;
- an optional SMT layer reasons about implications between different leaves;
- the result is evidence: equivalence, subset, different, witness and unknown.

Layer 2 is cached by `(revision, vocabulary version, atom order, compiler
version)` and can always be rebuilt.

### 4.3 Policy bundle and conversion report

A policy bundle is the complete, target-specific artifact set for one target
environment. A conversion report describes the semantic relationship:

```
exact | broader | narrower | incomparable | unsupported | unknown
```

It also records:

- source paths;
- dropped conditions, principals, resources and deny semantics;
- mapping version and confidence;
- target reimport result;
- required target artifacts and unresolved dependencies.

### 4.4 Intent evidence and candidates

```python
IntentEvidence:
    source: str          # file, URL, sample id, observation id
    span: str            # quoted text or structured sample
    kind: str            # requirement | document | sample_policy | sample_request | observation
    confidence: float
    assumptions: list[str]

IntentCandidate:
    intent: IntentSpec   # actors, actions, resources, conditions, obligations
    policy: Layer1Tree   # optional candidate policy
    evidence: list[IntentEvidence]
    confidence: float
    model: str
```

### 4.5 Behavior and JEV evidence

```python
AuditEvent:
    principal, action, resource, context, timestamp, result, volume, source

BehaviorEvidence:
    compliance: list[Finding]      # policy, obligation, SoD
    reasonableness: list[Finding]  # baseline, sequence, risk features
```

JEV receives facts, not raw policies. Its envelope carries the subject/resource/
action, the relevant revision, intent and policy references, evidence lists,
confidence and provenance.

## 5. Semantic conversion core

### 5.1 Structural semantics

The core preserves:

- `AND`, `OR`, `NOT`;
- `ALLOW` as a union shorthand and `DENY` as an exclusion shorthand;
- deny-overrides, permit-overrides and first-applicable where an adapter
  supports them;
- default-deny/default-allow handling at the decision boundary;
- ordered rules, targets, obligations and outcome metadata.

A deny-only policy under default deny grants nothing, but its denial set is
still retained. A leaf-level classification cannot determine the overall
effect; compare the whole policy.

### 5.2 Vocabulary, request universe and mapping

Define typed attributes and the request universe before claiming equivalence:

- principal and delegation context;
- action/operation;
- resource type/id/scope;
- environment/context attributes;
- obligations and outcome metadata.

Each mapping records:

- direction and source/target dialect;
- source and target constructs;
- preconditions and vocabulary version;
- evidence/confidence;
- relationship: exact, broader, narrower, unsupported or unknown.

Unsupported means the adapter has no representation. Unknown means the
relationship is unresolved. Neither may be reported as safe.

### 5.3 Semantic proof

- Boolean structure: ROBDD over declared atoms;
- leaf relationships: optional SMT/decision procedure on a restricted fragment;
- comparison: `A ∧ ¬B` and `B ∧ ¬A`;
- outputs: equivalent, subset, superset, disjoint, overlapping, unknown;
- witness: a concrete or symbolic assignment explaining a difference.

A symbolic witness may still need validation against real request constraints.

### 5.4 Target compiler and reimport

The target compiler needs:

- target capability profile;
- domain semantics (IAM, ordered firewall, agent/tool gateway);
- full policy bundle construction;
- source-path and mapping evidence;
- reimport of what the target actually accepted;
- classification of target defaults, drift and unsupported constructs.

A conversion is not complete when the emitter returns JSON. It is complete when
the reimported target semantics and the report agree with the approved revision.

### 5.5 Current implementation and gaps

Already present:

- provider parsers/emitters for AWS, Azure and GCP;
- editable tree and Postgres store/load;
- `canonicalize`;
- Boolean comparison over leaf atoms (`src/compare.py`, PR #9);
- risk, diff and cross-cloud design notes.

Not yet aligned:

- the current code uses `operator_onChildren` with `AND/OR/NOT`; the new schema
  introduces `ALLOW/DENY` and a column-name alignment is still open;
- the schema has no `ALLOW/DENY` runtime support yet;
- vocabulary mapping and target compiler are design-only;
- PR #5's `{domain, verb}` atoms are too coarse for the core;
- SMT leaf reasoning is optional and not implemented.

## 6. Distribution loop: complete policy to environments

### 6.1 What "complete" means

For each target, the bundle must include every artifact required for the policy
to take effect:

- policy / rule set;
- role definitions or role bindings / assignments;
- attachable scopes and principals;
- conditions, obligations and parameters;
- network firewall rules and ordered rule sets;
- AI model/agent/tool guardrails;
- target-specific defaults, quotas and ordering constraints.

If a required artifact or reference cannot be resolved, the state is `partial`,
`blocked` or `unsupported`, not `complete`.

### 6.2 Flow

```mermaid
flowchart LR
    REV[Approved revision] --> CAP[Target capability + dependency check]
    CAP --> BUNDLE[Complete policy bundle]
    BUNDLE --> PREVIEW[Semantic diff preview]
    PREVIEW --> APPROVE[Human approval]
    APPROVE --> RELEASE[Release manifest]
    RELEASE --> ENV[Target environment]
    ENV --> RECEIPT[Activation receipt]
    RECEIPT --> OBS[Observed target state]
    OBS --> DRIFT[Drift / partial / conflict]
    DRIFT --> RECONCILE[Reconcile or candidate revision]
    RECONCILE --> REV
```

States:

```
in_sync | drift | partial | blocked | unsupported | unknown
```

- `in_sync`: reimported target is equivalent to the approved revision;
- `drift`: target changed externally, or the approved revision changed;
- `conflict`: internal and external changes cannot be merged automatically;
- `partial`: only some targets/artifacts are active;
- `blocked`: a required identity/resource/scope is missing;
- `unknown`: observation or mapping is insufficient.

### 6.3 Sync semantics

Sync is reconciliation from the DAM-approved revision to targets, not
peer-to-peer AWS↔Azure editing. A central source of truth avoids loops and
conflicting writes. Each target records the release and artifact actually used.

### 6.4 Data

The lifecycle layer needs:

- release/revision identity and approval;
- manifest and artifact hashes;
- deployment targets, deliveries and activation receipts;
- observed target version/policy hash;
- drift/conflict/reconcile events.

## 7. Monitoring and improvement loop

### 7.1 Inputs

Audit logs from CloudTrail, Azure Activity, GCP Audit Logs, network controls,
AI gateways or application logs become `AuditEvent` records. Missing identity or
resource context remains unknown.

### 7.2 Two questions

**Compliance:** did the event violate the policy, obligation or SoD rule?

- evaluate against Layer 2;
- check MFA, approval, encryption, residency;
- check separation of duties and four-eyes;
- compare with the intent that produced the policy.

**Reasonableness:** the policy allowed it, but should it have?

- first-time sensitive action;
- time/geo/volume/frequency deviation;
- peer-group deviation;
- dormant account activation;
- wildcard or over-broad grant usage;
- role chaining or privilege-escalation path;
- sequence deviation.

### 7.3 The loop

```mermaid
flowchart LR
    AU[Audit events] --> COMP[Compliance]
    AU --> REAS[Reasonableness]
    L2[Policy Layer 2] --> COMP
    INT[Intent] --> COMP
    COMP --> EVID[Behavior evidence]
    REAS --> EVID
    EVID --> JEV[JEV: multi-valued + confidence]
    JEV --> TRIAGE[Human triage]
    TRIAGE --> CAND[Candidate revision]
    CAND --> PAP[PAP review]
    PAP --> CONV[Conversion core]
    CONV --> DIST[Distribution loop]
    DIST --> AU
```

A finding can mean:

- an actual violation;
- an overly wide guardrail (compliant but unreasonable);
- an overly tight guardrail (legitimate action denied);
- missing or stale evidence (unknown).

A legitimate denial is evidence to review, not permission to broaden access
automatically. Monitoring never changes active guardrails directly.

### 7.4 JEV output

```
allow | allow_with_monitoring | review | deny | unknown
```

Every verdict carries confidence, reasons, obligations, evidence and the
revision used. `unknown` is not collapsed into `allow`.

## 8. Intent and PAP

### 8.1 Arbitrary inputs

Natural language, documents, standards, sample policies, sample requests and
observed events all become `IntentEvidence` before model processing. Each item
keeps source, span, assumptions and confidence.

### 8.2 Multi-model cross-check

1. Run models independently; each returns an `IntentSpec`, optional policy tree
   and evidence links.
2. Compile candidate policies to Layer 2.
3. Group candidates by equivalence.
4. Produce a cluster graph and tree diff between classes.
5. Ask the human to resolve only disputes that block synthesis.

Voting is allowed only inside an equivalence class; different classes are a
dispute, not a minority to be averaged away.

### 8.3 Synthesis and verification

Use, in order of cost:

1. template instantiation for common patterns;
2. constraint/example solving;
3. LLM draft plus formal verification.

Verify positive/negative examples, intent constraints, obligations, baseline
diff and risk scan. Unsupported constructs remain visible. No synthesized policy
is deployed without human acceptance.

## 9. Agent-human UX

The agent's job is to reduce time to the point, not to produce more text.

### 9.1 Intent review

One screen: intent summary, confidence/consensus, top disputes, disputed tree
diff, target preview and accept/edit/ask/reject.

### 9.2 Distribution and sync view

One screen: per target status, changed permissions, broadening/narrowing,
release/activation state, observed drift, reconcile action.

### 9.3 Anomaly triage

One card: what happened, why flagged, JEV verdict/confidence, policy/intent/
baseline evidence, suggested action and feedback controls.

### 9.4 Interaction rules

- Ask only blocking questions; provide options and a default.
- Never hide unknown behind a confident label.
- Every claim links to evidence or a tree node.
- Progressive disclosure: summary first, raw evidence on demand.
- Batch review by principal, resource, verdict or rule.
- Keep undo; agent changes are proposals.
- Do not auto-apply policies or auto-close alerts.

## 10. Storage and versioning

Layer 1 uses the single `policy` table and its tree columns. Derived lifecycle
tables sit beside it:

| Table | Purpose |
|---|---|
| `release` / `artifact` | approved revision, manifest, hashes |
| `deployment` / `receipt` | target delivery and activation |
| `target_observation` | observed version/hash/drift |
| `intent_evidence` / `intent_candidate` | authoring provenance |
| `audit_event` / `behavior_finding` | monitoring evidence |
| `decision` | JEV verdict, confidence, reasons, obligations |

Version everything that changes semantics: policy revision, vocabulary/mapping,
atom order, compiler, model/prompt and JEV model. The development database is
recreated from the current schema; there is no supported cross-version migration
path in this phase.

## 11. Trust, privacy and reproducibility

- Redact sensitive identifiers before model calls; keep raw evidence local where
  possible.
- Record which model saw which evidence.
- Cache Layer 2 by version; invalidate on vocabulary or atom-order changes.
- Calibrate confidence against human decisions; agreement is not truth.
- Keep an audit trail of human overrides and JEV decisions.
- Build golden sets of intent inputs, policies, audit events and expected
  conversion reports.

## 12. Roadmap

| Phase | Deliverable | Depends on |
|---|---|---|
| 0 | Align schema, ALLOW/DENY, tree, store/loader and Layer 2 comparison | schema fix, PR #9 |
| 1 | One exact cross-provider conversion with mapping, report and reimport | Phase 0 |
| 2 | Complete policy bundles and distribution/reconcile | Phase 1 |
| 3 | Audit-log compliance and JEV evidence contract | Phase 0 |
| 4 | Reasonableness baselines and monitoring feedback loop | Phase 3 |
| 5 | Network and AI/agent domains; broader vocabulary | Phase 1 |

The key dependency is the core: distribution and monitoring cannot be more
reliable than the conversion and comparison they consume.

## 13. Open questions

1. What is the first provider/domain pair for the exact conversion, and what
   capability profile is supported?
2. Which artifacts belong to a "complete" IAM bundle for each target?
3. How are identity/resource prerequisites represented when inventory is
   incomplete?
4. What is JEV's exact value set and confidence scale?
5. Which audit-log sources and identity context are in scope first?
6. Is the first UX a web workspace, a chat surface or a pull-request report?
7. How much policy content may leave the local environment for model calls?
8. How is a deny-only policy's denial set carried through conversion and
   composition?

## 14. Relationship to the existing designs

- `requirements.md` owns DAM goals and use cases.
- `data_design_codex.md` owns the component inventory, simple-table schema,
  release/reconciliation and monitoring contracts; it supersedes the earlier
  conversion-only design.
- `data_design_gemini.md` remains the detailed dual-layer/ROBDD rationale and
  the earlier three-table alternative.
- `risk/` owns policy-level scan, diff and cross-cloud audit modules.
- PR #9 is the first Layer 2 comparison prototype; it should be aligned with the
  vocabulary and ALLOW/DENY model.
- PR #5 is the old cross-cloud experiment; its mapping must be rebuilt as part
  of the semantic conversion core.

The system should be judged by one core question and two loops:

> Does the target denote the same requests as the source under the declared
> vocabulary? Can the complete bundle be delivered and observed? Can monitoring
> turn real behavior into a reviewed candidate revision?
