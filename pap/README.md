# PAP (Policy Administration Point)

Rust implementation of the Policy Administration Point described in
[`DESIGN_PLAN.md`](DESIGN_PLAN.md). The existing Python code in `../src/` remains
the read-only reference prototype and fixture corpus.

## Phase 1 slice (in progress)

Implemented:

- `crates/pap-ir` — the neutral policy IR:
  - policy-level rule composition (`combiner`: `deny_overrides`,
    `permit_overrides`, `first_applicable`) and per-rule `effect`
    (`permit` / `deny`), kept separate from `AND` / `OR` / `NOT` set logic;
  - leaves tagged with a dimension (`principal`, `action`, `resource`,
    `condition`, `scope`);
  - JSON Pointer (`pointer`) and `ImportStatus` (`supported` / `partial` /
    `opaque`) on every node, plus non-fatal diagnostics;
  - condition leaves keep `condition_raw`, `condition_raw_type`,
    `condition_json`, and optional `condition_cel`;
  - parser helpers for RFC 6901 pointer escaping.
- `crates/pap-importers`:
  - `aws_iam` importer:
    - unwraps `Document`, `PolicyDocument` (object or JSON text), and
      `PolicyVersion.Document`;
    - supports `Statement` as object or array, `Allow` / `Deny`, `Sid`,
      `Action` / `NotAction`, `Resource` / `NotResource`, `Principal` /
      `NotPrincipal`, and `Condition`;
    - maps `Not*` fields to `NOT(leaf)` nodes and each `(operator, key)`
      condition to a condition leaf with a JSON Pointer to that entry;
    - classifies condition modifiers (`IfExists`, `ForAllValues`,
      `ForAnyValue`) and wildcard operators (`StringLike`, `ArnLike`) as
      `partial`, and unknown operators as `opaque` with diagnostics (never
      silently dropped);
    - rejects duplicate JSON keys (matching `src/document.py`) and malformed
      statements with pointer-qualified errors.
  - `azure_rbac` importer:
    - supports `roleDefinitions` in REST (`properties` wrapper), CLI, and
      PowerShell (`Actions` / `AssignableScopes`) shapes;
    - models `actions − notActions` and `dataActions − notDataActions` as
      `AND(positive, NOT(negative))`, unioned across permission blocks and
      control/data planes, and conjuncted with the `assignableScopes` leaf;
    - preserves Azure ABAC `condition` raw and marks it `opaque`;
    - supports `denyAssignments` as a `deny` rule over principals,
      `excludePrincipals` (`NOT` leaf), permissions, and scope;
    - explicitly rejects Azure Policy `policyDefinitions` / `policyAssignments`
      rather than dropping them.
- `pap-import` CLI — imports an AWS or Azure policy and prints the neutral IR as
  JSON.

Not yet implemented: Azure Policy `policyDefinitions` / `policyAssignments`,
`pap-store` / migrations, and the Phase 2 vocabulary, Cedar translator and
symbolic analyzer.

## Layout

```text
pap/
├── Cargo.toml
├── crates/
│   ├── pap-ir/
│   └── pap-importers/
│       ├── src/aws_iam.rs
│       ├── src/azure_rbac.rs
│       ├── src/bin/pap-import.rs
│       └── tests/
│           ├── aws_iam.rs
│           └── azure_rbac.rs
├── DESIGN_PLAN.md
└── plan_claude_opinion.md
```

## Build and test

```sh
cd pap
cargo test
```

## Try the importer

```sh
cd pap
cargo run -p pap-importers --bin pap-import -- aws ../examples/aws-create-user-with-tags.json
cargo run -p pap-importers --bin pap-import -- azure ../examples/azure-classic-vm-role.json
```

The output is the neutral IR (`pap.ir/v1`) for the policy: a `combiner`, one
`rule` per AWS statement, an `AND` body of dimension leaves, JSON Pointers back
into the AWS document, and diagnostics for constructs that are only partially
understood.
