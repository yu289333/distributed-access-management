# PAP Clean Design & 3-Phase Implementation Plan

> **Scope:** Modular Policy Administration Point (PAP) workspace for the Distributed Access Manager (DAM) SaaS platform, implementing [`docs/requirements.md`](../docs/requirements.md), [`docs/architecture.svg`](../docs/architecture.svg), and [`docs/pap_design.svg`](../docs/pap_design.svg).
>
> **Relationship to existing code:** The existing Python modules in [`src/`](../src), [`db/policy.sql`](../db/policy.sql), and [`examples/`](../examples) serve as a **read-only reference prototype** and test fixture corpus. This `pap/` codebase starts clean with an explicit Cedar-centered architecture.

---

## 1. Language & Technology Stack Recommendation

### Recommended Stack: **Rust** (PAP Backend + Cedar Engine) + **TypeScript/React** (Admin Workbench UI)

**Why Rust is the best language for working with AWS Cedar:**
1. **Native home of `cedar-policy` and `cedar-policy-symcc`:**
   - AWS Cedar's reference implementation (`cedar-policy`)—including the DSL parser, entity schema validator, formatter, and authorizer—is written natively in Rust.
   - Critically, **`cedar-policy-symcc`** (the **Cedar Symbolic Compiler** that translates policies + schemas into SMT formulas for equivalence, superset/subset, disjointness, and counterexample witness generation with `cvc5`) is also a Rust crate. No other language has first-class native access to `cedar-policy-symcc` without shelling out or wrapping Rust via FFI.
2. **Ideal fit for ASTs, Policy Trees, and Translators:**
   - Algebraic enums (`enum PolicyNodeKind`, `enum Fidelity`, `enum ComparisonVerdict`) and exhaustive `match` checks prevent silent unhandled variants when translating between AWS, Azure, GCP, and Cedar.
3. **Strong runtime & worker isolation:**
   - Clean async HTTP APIs (`axum`), compile-time checked PostgreSQL queries (`sqlx`), and predictable memory/timeout isolation around `cvc5` solver worker processes.

**Frontend (Human Admin Workbench):**
- **TypeScript + React** with **`cedar-wasm`** (official Cedar WASM package) for instant browser-side Cedar DSL syntax and schema validation, rich tree/JSON-pointer diff highlighting, and interactive incompatibility resolution.

*(Alternative if you ever prefer Go or TypeScript for cloud SDK orchestration: keep **Rust** as a standalone `cedar-analysis-service` microservice exposing gRPC/HTTP for `cedar-policy-symcc`, and call it from your API layer. Starting directly in a single Rust Cargo workspace keeps Phase 1–3 simpler with zero IPC overhead.)*

---

## 2. Proposed Folder Structure for `pap/`

```text
pap/
├── DESIGN_PLAN.md                 # This architecture, folder layout & 3-phase roadmap
├── Cargo.toml                     # Rust workspace manifest
├── migrations/                    # Clean PostgreSQL DDL migrations (evolved from db/policy.sql)
│   └── 0001_initial_schema.sql
├── schemas/                       # Versioned domain vocabularies & generated Cedar schemas
│   └── cloud_iam_v1/
│       ├── vocabulary.json
│       └── cloud_iam.cedarschema
├── fixtures/                      # Golden AWS / Azure test cases & incompatibility scenarios
│   ├── aws/                       # Referenced/imported from ../examples/
│   ├── azure/
│   └── conversions/               # Expected AWS -> Azure results, witnesses & loss reports
├── crates/
│   ├── pap-ir/                    # Core Neutral Policy IR (Layer 1 tree, dimensions,
│   │                              # source JSON pointers, fidelity tags, loss diagnostics)
│   ├── pap-vocab/                 # Versioned domain vocabulary & Cedar Entity Schema builder
│   ├── pap-importers/             # Isolated external JSON importers:
│   │   └── src/
│   │       ├── aws_iam.rs         # AWS IAM policy JSON -> Neutral IR + source map
│   │       ├── azure_rbac.rs      # Azure RBAC / Policy / DenyAssignment JSON -> Neutral IR
│   │       └── network.rs         # (Later) AWS Security Groups & Azure NSGs (L1-L6)
│   ├── pap-translators/           # Bidirectional platform translators + round-trip verifier
│   │   └── src/
│   │       ├── aws_cedar.rs       # Neutral IR / AWS <-> Cedar DSL
│   │       ├── azure_cedar.rs     # Neutral IR / Azure <-> Cedar DSL
│   │       └── roundtrip.rs       # Emit -> Re-import -> Cedar diff verification
│   ├── pap-cedar/                 # `cedar-policy` + `cedar-policy-symcc` + `cvc5` worker pool
│   │   └── src/
│   │       ├── compiler.rs        # Cedar DSL + schema validation
│   │       ├── analyzer.rs        # Equivalent / More / Less Permissive / Incomparable / Unknown
│   │       └── witnesses.rs       # Counterexample request formatting for humans
│   ├── pap-store/                 # PostgreSQL persistence (`sqlx`), revisions, copy-on-edit leaves
│   ├── pap-release/               # Release gate, waivers, connectors/vault, state drift sync
│   └── pap-server/                # HTTP/JSON API for importers, conversion jobs & Workbench UI
└── workbench/                     # TypeScript + React Human Admin Workbench UI
    ├── package.json
    └── src/
        ├── pages/                 # Import, AWS->Azure Conversion Review, Cedar Diff Inspector
        └── components/            # JSON-pointer highlighter, loss-resolution wizard, witness viewer
```

---

## 3. 3-Phase Design & Coding Plan

### Phase 1 — Public Cloud Policy Importers (AWS & Azure JSON $\to$ Neutral IR)
**Goal:** Parse raw AWS and Azure policy JSON text into a clean, lossless, conversion-ready Neutral IR before attempting cross-cloud translation.

**Deliverables (`pap-ir`, `pap-importers`, `pap-store`):**
1. **Define the Neutral Policy IR (`pap-ir`):**
   - Separate rule composition (`COMBINER`: `DENY_OVERRIDES` / `PERMIT_OVERRIDES` / `FIRST_APPLICABLE`, `RULE`: `PERMIT` / `DENY`) from pure set logic (`AND` / `OR` / `NOT`).
   - Tag every leaf with an IAM `Dimension` (`PRINCIPAL`, `ACTION`, `RESOURCE`, `CONDITION`, `SCOPE`) rather than keeping `{"Effect": "Allow"}` as a leaf (improving on `src/providers/aws/parser.py`).
   - Attach **Source Span (`json_pointer`)** (e.g., `/Statement/0/Condition/StringEquals`) and **Import Diagnostics** (`Supported`, `Partial`, `Opaque`) to every node so downstream tools know *exact* source locations.
   - Retain `condition_raw`, `condition_raw_type`, `condition_json`, and optional `condition_cel` on every leaf.
2. **Implement `aws_iam.rs` Importer:**
   - Support AWS Statement objects/arrays and wrappers (`Document`, `PolicyDocument`, `PolicyVersion.Document`), `Effect`, `Action`/`NotAction`, `Resource`/`NotResource`, `Principal`/`NotPrincipal`, and `Condition` blocks (referencing edge cases in [`src/providers/aws/parser.py`](../src/providers/aws/parser.py) and [`examples/`](../examples)).
   - Normalize `NotAction`/`NotResource`/`NotPrincipal` cleanly into `NOT(...)` nodes over typed leaves.
   - Parse common AWS `Condition` operators (`StringEquals`, `StringLike`, `IpAddress`, `Bool`, `ArnLike`, `*IfExists`) into structured predicates, preserving unknown operators as `Opaque` leaves with source JSON pointers.
3. **Implement `azure_rbac.rs` Importer:**
   - Support Azure `roleDefinitions` (`actions`, `notActions`, `dataActions`, `notDataActions`, `assignableScopes`, ABAC `condition`), `denyAssignments`, and `policyDefinitions`/`policyAssignments` (referencing [`src/providers/azure/parser.py`](../src/providers/azure/parser.py)).
   - Flag ARM template expressions (`[...]`) and array aliases (`[*]`) explicitly as `Opaque` with diagnostics rather than crashing or silently dropping them.
4. **Phase 1 Acceptance Checks:**
   - Round-trip structural validation on all AWS and Azure sample JSONs in [`examples/`](../examples) and [`db/`](../db).
   - PostgreSQL persistence (`0001_initial_schema.sql`) storing and reloading full trees with source JSON pointers intact.

---

### Phase 2 — Shared Vocabulary, AWS Cedar Core & AWS-to-Azure Converter
**Goal:** Translate imported AWS & Azure IRs into a shared domain vocabulary + Cedar DSL, verify equivalence/tightness with `cedar-policy-symcc`, and emit Azure policies with explicit incompatibility reports.

**Deliverables (`pap-vocab`, `pap-translators`, `pap-cedar`):**
1. **Versioned Domain Vocabulary & Cedar Schema (`pap-vocab`):**
   - Define `cloud_iam_v1`: canonical `Principal`, `Action` taxonomy (mapping common AWS IAM actions to Azure RBAC operations where equivalent), `Resource` / `Scope` hierarchy, and shared context attributes (IP CIDR, MFA, tags, time).
   - Generate the corresponding `.cedarschema` automatically from the vocabulary definition.
2. **Cedar Compiler & Symbolic Analyzer (`pap-cedar`):**
   - Compile translated IR policies into `cedar-policy` `PolicySet`s.
   - Wrap `cedar-policy-symcc` + sandboxed `cvc5` workers with per-job timeouts returning:
     - `Equivalent`
     - `MorePermissive` (superset)
     - `LessPermissive` (subset / tighter)
     - `Disjoint`
     - `Incomparable` + concrete **counterexample witness** (`principal`, `action`, `resource`, `context`)
     - `Unknown` (on timeout or unmodeled `Opaque` predicates—never treated as a proof)
3. **AWS $\to$ Azure Converter (`pap-translators`):**
   - Map `AWS IR -> Cedar/Vocabulary IR -> Azure Target IR -> Azure JSON` (and verify via **Round-Trip Re-import**: re-parse emitted Azure JSON and compare against the AWS source in `pap-cedar`).
   - Classify every converted construct as **`Exact` | `Broader` | `Narrower` | `Unsupported` | `Unknown`** with its source `json_pointer`.
   - Explicitly catch and surface core **AWS-to-Azure incompatibilities** instead of silently dropping them:
     - **Inline `Deny` statements in AWS IAM** vs **allow-only Azure RBAC roles** (recommend splitting into an Azure Deny Assignment / Azure Policy `deny` rule, or admin review).
     - **Fine-grained AWS Resource ARNs & `Condition` keys** vs **Azure `assignableScopes` & supported ABAC providers** (flag scope widening when Azure lacks resource-level condition support).
     - **`NotPrincipal` / `*IfExists` modifiers** with no direct 1:1 Azure RBAC equivalent.
4. **Phase 2 Acceptance Checks:**
   - Golden conversion test suite: exact match case, known scope-widening (`Broader`) case caught by `cedar-policy-symcc` witness, and unsupported construct flagged with exact JSON pointer.

---

### Phase 3 — Human Admin Workbench & Gated Release
**Goal:** Enable human security admins to inspect machine conversions, resolve AWS–Azure incompatibilities interactively, re-verify impact in Cedar, and approve exports through a strict Release Gate.

**Deliverables (`pap-server`, `pap-release`, `workbench/`):**
1. **Workbench Backend API (`pap-server` & `pap-release`):**
   - Endpoints for importing AWS/Azure JSON, running conversion + `pap-cedar` comparison jobs, recording admin resolutions/waivers, and persisting immutable revisions.
   - **Release Gate:** Blocks target export if any verdict is `Unknown` (without an explicit waiver) or if any `Unsupported`/`Broader`/`Narrower` item lacks an admin resolution.
2. **Human Admin Workbench UI (`workbench/`):**
   - **Split-Pane Policy & JSON Inspector:** Left pane shows original AWS JSON with failing `json_pointer` nodes highlighted; right pane shows generated Azure JSON + Cedar DSL view.
   - **Cedar Verdict & Counterexample Panel:** Displays `Equivalent` / `More Permissive` / `Less Permissive` / `Incomparable` badges and human-readable counterexample requests (e.g., *"Permitted by Azure draft, denied by AWS source: Principal=..., Action=..., Resource=..."*).
   - **Interactive Incompatibility Resolution Actions:**
     1. **Edit / Substitute** the target Azure rule (using live `cedar-wasm` + schema validation).
     2. **Split Target Artifact** (e.g., split an AWS `Allow + Deny` policy into Azure RBAC Role + Azure Policy/Deny Assignment).
     3. **Exclude Rule** or **Accept Risk with Waiver** (requiring written rationale stored in the audit log).
   - **Instant Re-Verify Loop:** Every manual admin edit immediately re-runs `pap-cedar` against the original AWS source so the admin sees whether their edit tightened or loosened access before clicking **Approve & Release**.
3. **Phase 3 Acceptance Checks:**
   - End-to-end test: import an AWS IAM policy with an incompatible `Deny` or `Condition`, convert to Azure, observe the blocked Release Gate, resolve via Workbench API, confirm updated Cedar verdict, and pass Release Gate export.
