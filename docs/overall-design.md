# Overall design: intent, policy, behavior, and JEV

Status: proposal. This document connects the existing requirements and data
designs with two newer goals: constructing policies from intent, and detecting
abnormal behavior against audit logs. It does not replace the detailed designs;
it fixes their boundaries and the flow between them.

Related documents:

- [requirements.md](requirements.md) - the original goals and use cases;
- [data_design_gemini.md](data_design_gemini.md) - dual-layer IR, ROBDD, schema;
- [data_design_codex.md](data_design_codex.md) - conversion, editing, comparison;
- [risk/README.md](risk/README.md) - static scan, semantic diff, cross-cloud audit.

## 1. Scope

The system has three planes and one decision boundary:

| Plane | Input | Output |
|---|---|---|
| Intent | natural language, documents, samples, observed events | structured intent + evidence + candidate policies |
| Policy | intent, provider policy, mapping | editable tree, semantic IR, emitted policy |
| Behavior | audit logs, context | compliance and reasonableness evidence |
| JEV | evidence from all three planes | multi-valued verdict + confidence |

The first version is offline/batch. No provider API or JEV API is required.
The same contracts can later be exposed as services.

## 2. Design principles

1. **Separate intent, policy, and behavior.** A policy allows something; that
   does not make the behavior reasonable. Intent explains why the policy exists.
2. **Layer 1 preserves; Layer 2 proves.** The editable tree is the source of
   truth for editing and emission. The semantic IR is derived and canonical
   enough for comparison.
3. **Agent proposes, human decides.** The agent prepares evidence, options, and
   diffs. It does not auto-apply a policy or auto-close an alert.
4. **Evidence before conclusion.** Every finding, diff, and verdict carries
   provenance, confidence, and the assumptions used.
5. **Disagreement is information.** Multi-model disagreement is shown as a
   ranked dispute, not averaged away.
6. **Unknown is a first-class value.** Missing mappings, unsupported
   conditions, timeouts, and ambiguous intent are reported as unknown.
7. **Deterministic where it matters.** Given the same inputs and versions, the
   policy tree, vocabulary, atom order, and comparison result are reproducible.
8. **No API dependency.** JSON files, database tables, and batch jobs are the
   first integration surface.

## 3. System overview

```mermaid
flowchart TD
    NL[Natural language] --> IE[Intent evidence]
    DOC[Documents] --> IE
    SAMPLE[Samples / discovered policy] --> IE
    LOGS[Audit logs] --> BE[Behavior events]

    IE --> IC[Intent candidates]
    IC --> CROSS[Multi-model cross-check]
    CROSS --> GRAPH[Cluster graph + tree diff]
    GRAPH --> HUMAN[Human resolution]
    HUMAN --> SPEC[Intent spec]
    SPEC --> SYN[Policy synthesis]
    SYN --> L1[Layer 1: editable tree]
    L1 --> L2[Layer 2: AtomRegistry + allow/deny + BDD]
    L2 --> VERIFY[Verification / risk / diff]
    VERIFY --> OUT[Provider policy + conversion report]

    BE --> COMP[Compliance evaluation]
    BE --> REASON[Reasonableness features]
    L2 --> COMP
    COMP --> EVID[Evidence]
    REASON --> EVID
    VERIFY --> EVID
    SPEC --> EVID
    EVID --> JEV[JEV decision model]
    JEV --> DEC[Verdict + confidence + reasons]
    DEC --> HUMAN
```

## 4. Shared representations

### 4.1 Layer 1: editable tree

Layer 1 is the source of truth for editing and emission. It preserves:

- the original payload and source spelling;
- rule boundaries, effects, and ordered children;
- provider metadata and source paths;
- leaf predicates in raw/JSON/CEL forms.

The concrete schema is proposed in the data designs
(`policy_document`, `policy_node`, `set_definition`). The current
`db/policy_1.sql` is a draft and must not be treated as executable.

### 4.2 Layer 2: semantic IR

Layer 2 is derived from Layer 1:

- `AtomRegistry` assigns a stable identity to each leaf predicate;
- `(allow, deny)` keeps decision semantics separate;
- a fixed atom order compiles both expressions to a reduced ordered BDD;
- an optional SMT layer reasons about relationships between different leaves.

Layer 2 is used for equivalence, subset, drift, risk, and the compliance part of
behavior detection. It is cached by `(policy revision, vocabulary version,
atom order)` and can always be rebuilt.

**Layer 1 to Layer 2:**

```mermaid
flowchart LR
    SRC[Provider JSON] --> P[Parser]
    P --> L1[Layer 1 editable tree]
    L1 <--> DB[(PostgreSQL)]
    L1 <--> ED[Editor]
    L1 --> EM[Emitter] --> OUT[Provider JSON]
    L1 --> C[Compiler]
    C --> AR[AtomRegistry]
    C --> AD[(allow, deny)]
    AD --> BDD[ROBDD]
    BDD --> CMP[compare / verify]
    L1 --> RS[risk scan]
```

### 4.3 Intent evidence and candidates

```python
IntentEvidence:
    source: str          # file, URL, log id
    span: str            # quoted text or structured sample
    kind: str            # requirement | document | sample_policy | sample_request | observation
    confidence: float
    assumptions: list[str]
```

```python
IntentCandidate:
    intent: IntentSpec   # actors, actions, resources, conditions, obligations
    policy: Layer1Tree   # optional candidate policy
    evidence: list[IntentEvidence]
    confidence: float
    model: str
```

### 4.4 Behavior evidence

```python
AuditEvent:
    principal, action, resource, context, timestamp,
    result, volume, source
```

```python
BehaviorEvidence:
    compliance: list[Finding]     # policy, obligation, SoD
    reasonableness: list[Finding] # baseline, sequence, risk features
```

### 4.5 JEV evidence envelope

JEV receives facts, not raw policies:

```json
{
  "subject": {"type": "principal", "id": "..."},
  "resource": {"type": "object", "id": "..."},
  "action": "...",
  "intent": {"id": "...", "confidence": 0.8},
  "policy": {"revision": "...", "provider": "..."},
  "evidence": {
    "compliance": [],
    "reasonableness": [],
    "policy_risk": [],
    "diff": {}
  },
  "confidence": 0.72,
  "provenance": {}
}
```

## 5. Intent plane

### 5.1 Arbitrary inputs

The input is not a fixed form. It can be:

- a paragraph from a security standard;
- an old policy document;
- a sample policy discovered in a cloud account;
- a sample request, positive or negative;
- an audit observation that illustrates an undesired outcome.

Every input becomes `IntentEvidence` before any model sees it. This keeps
provenance and lets a human correct the evidence instead of arguing with a
model's summary.

### 5.2 Multi-model extraction

Run several models or prompts independently. Each returns:

- an `IntentSpec`;
- an optional candidate policy tree;
- the evidence spans it used;
- assumptions and confidence.

Models must not share intermediate text. The comparison happens after
normalization, not during generation.

### 5.3 Cross-check and clustering

1. Compile every candidate policy to Layer 2.
2. Group candidates with `equivalent` comparison.
3. For different groups, compute `subset` / `different` / `unknown`.
4. Produce a cluster graph:
   - node = one equivalence class;
   - size = number of models in the class;
   - edge = relationship between classes;
   - color = risk level of the disputed branch.
5. Produce a tree diff between the consensus representative and each dissenting
   class. Annotate every changed node with the models and evidence that support
   it.

Voting is allowed only inside an equivalence class. Different classes are a
dispute, not a minority vote to be averaged away.

**Cross-model cluster graph:**

```mermaid
flowchart LR
    C1["Cluster A<br/>3 models"] -->|subset| C2["Cluster B<br/>1 model"]
    C1 -->|different| C3["Cluster C<br/>1 model"]
    C2 -->|different| C3
    C1 -.->|click to inspect| D[Tree diff A vs B]
```

The graph is intentionally small: one node per equivalence class, not one node
per model. Clicking a node opens the tree diff.

**Tree diff inside a dispute:**

```mermaid
flowchart TB
    subgraph Consensus
        R1[OR root]
        A1[Allow statement]
        A2[Allow statement]
        R1 --> A1
        R1 --> A2
    end
    subgraph Dissent
        R2[OR root]
        B1[Allow statement]
        B2["Allow statement<br/>+ MFA condition"]
        R2 --> B1
        R2 --> B2
    end
    A2 -.->|changed| B2
    classDef changed fill:#fee2e2,stroke:#ef4444,stroke-width:2px;
    class B2 changed;
```

### 5.4 Synthesis and verification

Synthesis has three modes, in increasing cost:

1. **Template instantiation** for common patterns (RBAC, ABAC, MFA, scope).
2. **Constraint/example solving** from positive and negative requests.
3. **LLM draft plus formal verification** for unusual intent.

Every mode produces a Layer 1 tree and a verification report:

- positive examples must be allowed;
- negative examples must be denied;
- intent constraints and obligations must hold;
- the result is compared with the baseline;
- static risk scan flags over-broad grants;
- unsupported constructs are reported, not dropped.

No synthesized policy is deployed without human acceptance.

## 6. Policy plane

The policy plane already contains the core of the repository:

- provider parsers produce Layer 1 trees;
- the store and loader persist and reload them;
- emitters reconstruct provider documents;
- `canonicalize` produces a deterministic reduced view;
- `compare` (PR #9) provides Boolean equivalence/subset;
- the risk designs cover static scan, semantic diff, and cross-cloud audit.

The overall design adds two requirements:

1. **Intent traceability**: every policy node may reference the intent evidence
   that caused it.
2. **Conversion honesty**: any cross-provider output carries a report with
   `exact`, `broader`, `narrower`, `incomparable`, `unsupported`, or `unknown`,
   with source paths.

**Policy pipeline:**

```mermaid
flowchart LR
    INT[Intent spec] --> SYN[Synthesis]
    SYN --> L1[Layer 1 tree]
    L1 --> L2[Layer 2 IR]
    L2 --> VER[Verify: examples + BDD/SMT]
    VER --> RISK[Risk scan + semantic diff]
    RISK --> EMIT[Emit provider policy]
    L1 --> EMIT
    EMIT --> REPORT[Conversion report]
```

## 7. Behavior plane

### 7.1 Normalization

Audit logs from CloudTrail, Azure Activity, GCP Audit Logs, or application logs
are normalized to `AuditEvent`. Missing identity/resource context is recorded as
unknown, not invented.

### 7.2 Compliance

Compliance asks: did the event violate the policy, an obligation, or a
separation-of-duties rule?

- evaluate the request against Layer 2;
- check obligations (MFA, approval, encryption, residency);
- check SoD and four-eyes rules;
- compare with the intent that produced the policy.

A denial from policy is a compliance finding. A missing obligation is a
compliance finding even when the action is allowed.

### 7.3 Reasonableness

Reasonableness asks: the policy allowed it, but should it have?

Initial features:

- first occurrence of a sensitive action for this principal;
- time-of-day and geographic deviation;
- volume and resource-count deviation;
- peer-group deviation;
- dormant account activation;
- use of a wildcard grant;
- role chaining or privilege-escalation path;
- sequence deviation from the principal's history.

Start with explicit rules and peer baselines. Add statistical or sequence models
only after the rule-based pipeline has labels and an evaluation set.

### 7.4 JEV decision

JEV combines compliance and reasonableness evidence with intent and policy
context. The output is multi-valued and carries confidence:

```
allow | allow_with_monitoring | review | deny | unknown
```

A `review` verdict means the evidence is sufficient to ask a human, not that the
behavior is proven malicious. An `unknown` verdict means evidence is missing or
the model could not decide; it must not be collapsed into `allow`.

**Behavior evidence flow:**

```mermaid
flowchart TD
    LOGS[Audit logs] --> N[Normalize]
    N --> E[AuditEvent + identity/resource context]
    E --> C[Compliance]
    E --> R[Reasonableness]
    L2[Policy Layer 2] --> C
    INT[Intent spec] --> C
    C --> EV[Behavior evidence]
    R --> EV
    EV --> JEV[JEV]
    JEV --> V[Verdict + confidence]
    V --> T[Human triage]
    T --> F[Feedback / labels]
    F --> R
```

**JEV verdict flow:**

```mermaid
flowchart LR
    E[Evidence] --> J[JEV]
    J --> A[allow]
    J --> M[allow_with_monitoring]
    J --> R[review]
    J --> D[deny]
    J --> U[unknown]
    R --> H[Human review]
    H --> A
    H --> D
    H --> U
```

## 8. Agent-human UX

The agent's job is to reduce the time to the point, not to produce more text.

### 8.1 Intent review

One screen, top to bottom:

1. **Intent summary** in one sentence.
2. **Confidence and consensus**: how many models agree, what is assumed.
3. **Top disputes**, ordered by risk and impact. Each dispute shows the
   competing positions, the evidence spans, and the affected policy nodes.
4. **Tree diff** of the disputed subtree against the consensus.
5. **Target policy preview** after acceptance.
6. **Actions**: accept, edit, ask, reject.

### 8.2 Policy diff

For a generated or changed policy:

- show semantic diff, not text diff;
- group changes into broadened / narrowed / equivalent / different / unknown;
- expand a change to its tree path and source evidence;
- show the conversion report for cross-provider output.

### 8.3 Anomaly triage

A single card answers:

1. what happened;
2. why it was flagged: compliance, reasonableness, or both;
3. JEV verdict and confidence;
4. the evidence: policy, intent, baseline, similar events;
5. suggested actions: allow, monitor, review, deny, ask owner;
6. feedback controls: accept, dismiss, allowlist, tune threshold.

### 8.4 Interaction rules

- Ask only blocking questions; provide options and a default.
- Never hide `unknown` behind a confident label.
- Every claim links to evidence or a tree node.
- Progressive disclosure: summary first, raw evidence on demand.
- Support batch review by principal, resource, verdict, or rule.
- Keep an undo path; agent changes are proposals until accepted.
- Do not auto-apply policies or auto-close alerts.

**Agent-human interaction sequence:**

```mermaid
sequenceDiagram
    actor Human
    participant Agent
    participant Models
    participant Policy
    participant JEV
    Human->>Agent: intent, documents, samples
    Agent->>Models: independent drafts
    Models-->>Agent: intent and policy candidates
    Agent->>Agent: compile Layer 2, cluster, tree diff
    Agent-->>Human: summary, disputes, tree diff
    Human->>Agent: accept, edit, or ask
    Agent->>Policy: synthesize and verify
    Policy-->>Agent: Layer 1 tree and report
    Agent-->>Human: target policy diff
    Human->>JEV: approve intent and policy evidence
    JEV-->>Human: verdict, confidence, reasons
```

## 9. Storage and versioning

Layer 1 uses the tables proposed in the data designs. The evidence plane needs
additional derived tables:

| Table | Purpose |
|---|---|
| `intent_evidence` | source span, kind, confidence, assumptions |
| `intent_candidate` | structured intent, model, evidence links, confidence |
| `policy_candidate` | candidate tree, intent link, verification report |
| `audit_event` | normalized event |
| `behavior_finding` | compliance/reasonableness finding |
| `decision` | JEV verdict, confidence, reasons, obligations |

**Policy and evidence relationships:**

```mermaid
erDiagram
    policy_document ||--o{ policy_node : contains
    set_definition ||--o{ policy_node : defines
    intent_evidence ||--o{ intent_candidate : supports
    intent_candidate ||--o{ policy_candidate : generates
    policy_candidate ||--o{ policy_node : candidate
    audit_event ||--o{ behavior_finding : produces
    behavior_finding ||--o{ decision : informs
```

Version everything that changes semantics:

- policy revision;
- vocabulary and mapping version;
- atom order / Layer 2 compiler version;
- model and prompt version;
- JEV model version.

The development database is recreated from the current schema. There is no
supported cross-version migration path in this phase.

## 10. Trust, privacy, and reproducibility

- Policies and audit logs contain sensitive identifiers. Redact before sending
  content to models; keep raw evidence local when possible.
- Record which model saw which evidence.
- Cache Layer 2 by version; invalidate on vocabulary or atom-order changes.
- Calibrate confidence against human decisions; agreement is not truth.
- Build a golden set of intent inputs, policies, and audit events for regression
  tests.
- Keep an audit trail of human overrides and JEV decisions.

## 11. Roadmap

| Phase | Deliverable | Depends on |
|---|---|---|
| 0 | Executable Layer 1 schema, Layer 2 core, `compare` | schema fix, PR #9 |
| 1 | Static risk scan and semantic diff | Phase 0 |
| 2 | Intent ingestion and multi-model cross-check, offline UX | Phase 0 |
| 3 | Behavior compliance and JEV evidence contract | Phase 0, policy evaluator |
| 4 | Reasonableness baselines and anomaly models | Phase 3, labels |
| 5 | Cross-cloud audit and conversion report | vocabulary mapping |

**Dependency graph:**

```mermaid
flowchart LR
    P0[Phase 0<br/>schema + Layer 2 + compare] --> P1[Phase 1<br/>risk + diff]
    P0 --> P2[Phase 2<br/>intent + UX]
    P0 --> P3[Phase 3<br/>behavior + JEV]
    P1 --> P3
    P2 --> P3
    P3 --> P4[Phase 4<br/>baselines + ML]
    P1 --> P5[Phase 5<br/>cross-cloud audit]
```

The intent and behavior planes can be developed in parallel after Phase 0, as
long as they share the evidence envelope.

## 12. Open questions

1. What is the minimum `IntentSpec` that covers the first use cases without
   becoming a programming language?
2. Which models are in the cross-check set, and how are their versions pinned?
3. What is JEV's exact value set and confidence scale?
4. Which audit-log sources are in scope first, and what identity/resource
   context is available?
5. Is the first UX a web workspace, a chat surface, or a report attached to a
   pull request?
6. How much policy content may leave the local environment for model calls?
7. Which schema wins: the current draft, the Gemini proposal, or the Codex
   refinement?

## 13. Relationship to the existing designs

- **requirements.md** owns the problem statement and use cases.
- **data_design_gemini.md** owns the dual-layer IR and the canonical-comparison
  argument.
- **data_design_codex.md** owns the conversion/editing/comparison contract and
  the implementation sequence.
- **risk/** owns the policy-plane detection rules.
- **PR #9** is the first Layer 2 prototype; it should either be adopted into the
  AtomRegistry design or kept as a reference implementation.
- **PR #5** remains the cross-cloud experiment; its vocabulary is the input to
  the cross-cloud audit design.

This overall design deliberately keeps the three planes separate. A single
"risk score" or a single "intent model" would hide exactly the distinctions the
system needs: policy vs behavior, compliance vs reasonableness, evidence vs
decision.
