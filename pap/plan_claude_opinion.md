# Claude's Review of `pap/DESIGN_PLAN.md`

**Reviewed:** `pap/DESIGN_PLAN.md` (branch `design-20261128`, commit `d89002e`), against `docs/requirements.md`, `docs/architecture.svg` and `docs/pap_design.svg`.
**Date:** 2026-12-31
**Companion:** comments on the two diagrams are in [`docs/pap_design_claude_opinion.md`](../docs/pap_design_claude_opinion.md).

## Summary

The plan is consistent with the requirements and the diagrams, and its phase order (importers, then converter, then workbench) is right. I found no major disagreement with the overall approach. The issues below are mainly about the IR contents (1.2, 1.6), two Azure facts (1.4, 1.5), and the release gate rule (1.7). The Rust choice is endorsed with conditions (section 2).

## 1. Plan and cross-cutting issues

### 1.1 Phase ordering is right

Importers before converters is the correct order, and the plan's Phase 1 acceptance checks are good.

My one addition is a Cedar feasibility spike in parallel with Phase 1.
- Hand-translate about 10 fixtures from `examples/` and run SymCC on them.
- Record which constructs fall out as Opaque. I expect trouble with `StringLike` using `?`, with `${aws:username}`-style policy variables, and with some condition operators.
- The result determines what the Phase 2 IR must carry, and it is cheap to do now.

### 1.2 Too many condition representations

Every leaf carries `condition_raw`, `condition_json`, `condition_cel` and then Cedar DSL.

- Cedar is the analysis language, so CEL has no remaining job in new code.
- Keep three things per leaf: the raw source JSON, a typed predicate tree, and the source JSON Pointer.
- Cedar is derived from the typed predicate tree in Phase 2, never stored as a competing truth.

### 1.3 The Symbolic Set Reducer must never be part of a proof

Singleton, De Morgan and absorption rewrites are heuristics. They do not give a canonical form, so two equivalent trees can reduce differently.

- Use the reducer for display and caching only.
- Any Equivalent, Broader or Narrower claim must come from the Cedar analysis service.

### 1.4 The Azure deny-assignment advice is not realizable

The plan tells admins to split an AWS `Deny` into an Azure Deny Assignment. Microsoft documents that you cannot directly create your own deny assignments; they are created and managed by Azure. Deployment stacks can create them, but only for resources the stack manages. Azure Blueprints, the other source, retires on 2027-01-31.

Realistic resolutions for an AWS `Deny` are:

- an Azure Policy `deny` effect, where the construct concerns resource configuration
- an ABAC role-assignment condition, where the provider supports it
- removing or narrowing the matching Allow
- an explicit waiver

The PAP should still import existing deny assignments (read-only) for drift detection and audit.

### 1.5 Azure Policy is not RBAC

The plan puts `policyDefinitions` in `azure_rbac.rs`. Azure Policy governs resource properties and compliance, not who may perform an action.

- Give it its own importer module, `azure_policy.rs`.
- Mark most of it as unmappable to AWS IAM, with a diagnostic, rather than pretending to convert it.

### 1.6 No binding or attachment model

A policy document alone does not say who it applies to.

- An AWS identity policy has no principal until it is attached.
- An Azure role definition grants nothing until a role assignment binds it to a principal and a scope.

Phase 1 imports documents only, so it cannot express this. The IR needs two things:

- a **Binding** record: document + principal + scope
- a **policy kind**: identity, resource, trust, SCP, permission boundary, session policy

AWS effective permission also depends on the intersection of boundary and SCP with identity policies. That composition belongs in the vocabulary layer, not in individual importers.

### 1.7 Release gate rules disagree between documents

- The diagram says release is blocked only by `Unknown` without a waiver.
- The plan also blocks unresolved `Broader`, `Narrower` and `Unsupported`.

I recommend the plan's version, graded by direction:

| Verdict | Gate behavior |
|---|---|
| Equivalent | passes |
| Narrower (fail-safe) | needs admin acknowledgement |
| Broader, Incomparable, Unsupported, Unknown | needs a written waiver with rationale in the audit log |

The diagram should be updated to match.

### 1.8 Cedar analysis cost and maturity

- `cedar-policy-symcc` is young (0.1.x at the time of writing) and requires an external cvc5 (1.3.1 at the time of writing). Pin both exactly.
- Analysis runs per request environment (principal type, action, resource type) derived from the schema. Cost grows with the schema, so budget timeouts per environment and report partial results.
- A result is only as good as the schema. Policies are comparable only under one shared schema version, as the vocabulary layer already states.

### 1.9 Smaller points

- The plan says the migration evolves from `db/policy.sql`. The prototype schema is built around the old tree and CEL design, so I would design `0001` fresh around immutable revisions, bindings, diagnostics and resolutions.
- Define `Diagnostic` and `Resolution` as JSON Schema before writing code. Importers emit diagnostics, the workbench consumes both, and a schema contract lets the Rust backend and the TypeScript UI evolve separately.
- Include golden fixtures for the incompatibilities listed in Phase 2, plus negative fixtures for malformed policies.

## 2. Opinion on Rust

**Verdict: yes for the core, with conditions.** I would not call it the only reasonable choice, but I think it is a good one for this project.

### Reasons that hold up

1. **Cedar is Rust-native.** The `cedar-policy` crate provides parsing, schema validation and the authorizer. The `cedar-policy-symcc` crate is in the same upstream workspace. Using them directly avoids a translation layer in the part of the system where correctness matters most.
2. **The domain is a sum-type problem.** Verdicts (Equivalent, Broader, Narrower, Unsupported, Unknown), diagnostics, tree nodes and fidelity classes are closed sets. Exhaustive `match` turns "we forgot a case" into a compile error. For a tool whose whole job is to avoid silent semantic loss, that is worth a lot.
3. **Untrusted input.** The importers parse arbitrary JSON from outside the tenant, in a multi-tenant SaaS. Memory safety and no-panic discipline are valuable there, and Rust makes the no-crash goal (emit Opaque plus a diagnostic) easier to enforce.
4. **Solver isolation.** Running cvc5 workers with timeouts and resource limits is a process-management problem Rust handles well with `tokio`.

### Points I would not over-weight

- **"No other language has first-class access" is overstated.** SymCC drives cvc5 as an external process. A non-Rust service could shell out to a small Rust analysis binary. The advantage is real but is about convenience and type safety, not feasibility.
- **`cedar-wasm` in the browser** is useful for syntax and schema validation. I did not verify that it exposes SymCC analysis. Plan on all verdicts coming from the server.

### Risks and conditions

1. **Cloud SDK maturity.** AWS has an official Rust SDK. I am less certain about the maturity of the Azure and GCP Rust SDKs, and the plan relies on connectors for Azure, GCP, firewall and AI APIs. Verify them before Phase 3, and be ready to put connectors behind a small HTTP/gRPC boundary or call the REST APIs directly with a generated client.
2. **Team velocity.** The existing prototype is Python (about 30 modules, with CI and tests). A Rust rewrite costs time, and compile-edit cycles are slower for UI-adjacent and glue code. Confirm the people who will maintain this are comfortable with Rust, because the borrow checker is a real learning cost for a team that is new to it.
3. **A young dependency.** SymCC's API can change between releases. Wrap it behind the `pap-cedar` crate's own trait so a version bump touches one place.
4. **Do not let Rust leak into the contracts.** Keep the IR, `Diagnostic` and `Resolution` as language-neutral JSON Schema. That keeps the connectors, workbench, test tooling and any future services free to use another language.

### What I would do

- Start the Rust workspace with `pap-ir`, `pap-importers` and `pap-cedar` (the spike in 1.1), where the language pays for itself.
- Treat the server and connectors as replaceable. If the Azure or GCP SDK situation is poor, put them in a thin service in another language rather than bending the core.
- Use the Python prototype as a read-only oracle: run its parsers over `examples/` and compare coarse results (statement counts, effects, action sets) with the Rust importers during Phase 1. Retire it only after parity.
- Set an explicit review point after Phase 1. If the importers and the SymCC spike are painful, that is the cheapest moment to reconsider.


## 3. Suggested next steps

1. Write the IR, Diagnostic, Resolution and Binding contracts as JSON Schema.
2. Run the Cedar spike (1.1) alongside the AWS and Azure RBAC importers.
3. Add `azure_policy.rs` as a separate importer (1.5).
4. Revise the Phase 2 Azure resolution list per 1.4, and apply the gate rule in 1.7.
5. Settle the condition representation (1.2) before `pap-ir` is written.
