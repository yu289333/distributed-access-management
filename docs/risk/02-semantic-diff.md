# Risk detection: semantic diff and policy drift

Status: design proposal. Depends on the comparison tool proposed in PR #9
(`src/compare.py`).

## 1. Problem

A text diff of two policy documents is a poor review signal. Reordering
statements, formatting JSON, or rewriting `a AND b` as `b AND a` produces a
large diff with no semantic change. The opposite also happens: a small textual
edit can widen the effective permission set.

The normalized tree already carries the semantics. Comparing two trees as
Boolean functions gives a much better review signal:

- `equivalent` - nothing changed semantically;
- `a_subset_b` - the new policy is broader;
- `b_subset_a` - the new policy is narrower;
- `different` - both sides are incomparable;
- `unknown` - the comparison could not be proved.

Broadening is the main security event. Narrowing may be an availability or
automation risk, not a security risk.

## 2. Inputs and assumptions

- `baseline` and `current` trees are parsed from the same provider and intended
  to describe the same policy or role;
- leaves are matched by provider, detail, and normalized JSON/CEL expression;
- relative scope (account/subscription/project, resource) is part of the
  comparison context and must be recorded with the snapshot;
- a cross-provider comparison belongs to the cross-cloud audit design, not this
  one.

## 3. Core algorithm

```python
comparison = compare(baseline, current)
```

The result maps to review outcomes:

| Comparison | Drift classification | Default action |
|---|---|---|
| `equivalent` | unchanged | no finding |
| `a_subset_b` | broadened | high-severity finding |
| `b_subset_a` | narrowed | informational/availability finding |
| `different` | changed | review finding, with witness |
| `unknown` | unproved | manual review, never auto-approve |

For `different`, the counterexample from `compare` is a concrete assignment of
leaf atoms that satisfies one side and not the other. It is the minimum evidence
needed to explain the difference.

## 4. The atom-matching gap

The first `compare` version treats every leaf as an independent atom. That is
sound for Boolean structure, but it misses pattern containment:

- `s3:Get*` covers `s3:GetObject`;
- `Microsoft.Compute/*/read` covers a specific read action;
- a condition leaf may imply another condition.

Without pattern reasoning, the two sides have different atom sets and the
result is `unknown`, which is safe but noisy.

The diff layer should add a pattern-coverage step:

```python
@dataclass(frozen=True)
class AtomCoverage:
    baseline_atoms: frozenset[str]
    current_atoms: frozenset[str]
    added: frozenset[str]        # current-only, not covered by baseline
    removed: frozenset[str]      # baseline-only, not covered by current
    unknown: frozenset[str]      # cannot decide coverage
```

For the first version:

- action/resource patterns support the provider's wildcard syntax;
- every added atom that is not covered by the baseline is a broadening
  candidate;
- coverage that cannot be decided is reported as `unknown`, never as "safe".

Condition implication remains out of scope until an SMT-backed predicate
comparison exists.

## 5. Output

```json
{
  "policy": "example-role",
  "provider": "Azure",
  "result": "broadened",
  "witness": {"Microsoft.Compute/*/read": true},
  "added": ["Microsoft.Compute/*/read"],
  "removed": [],
  "unknown": [],
  "baseline_nodes": 17,
  "current_nodes": 19
}
```

The report should include the comparison result, the witness (when present), the
added/removed atoms, and the scope metadata. It should not collapse everything
into one score.

## 6. Integration points

### Pull-request gate

A CI job parses the baseline and the changed policy, runs the diff, and fails on
`broadened`. `different` and `unknown` require an explicit review label or an
allowlist entry. `equivalent` passes without human review.

### Scheduled drift scan

A scheduled job fetches the provider's current policy, parses it, and compares it
with the last approved snapshot. Findings are stored and deduplicated by
`(policy, baseline, current)`.

### Storage

The policy table can already hold multiple roots. Drift needs stable snapshot
metadata:

- policy identity (provider, account/subscription/project, resource id, name);
- baseline revision and timestamp;
- comparison result and evidence.

A small `policy_snapshot`/`risk_event` table is enough; the full trees remain in
`policy`.

## 7. Tests

- two semantically equal trees with different shape (`T1`/`T2` majority
  example) -> `equivalent`;
- a policy that adds a wildcard action -> `broadened`;
- a policy that removes an action -> `narrowed`;
- same atoms, incomparable structure -> `different` with a witness;
- different atom sets that cannot be mapped -> `unknown`;
- canonicalized versus original -> `equivalent`;
- CLI and exit-code tests.

## 8. Phases

1. CLI `python -m src.risk diff baseline.json current.json`, exact atom
   comparison, JSON report.
2. Action/resource pattern coverage and added/removed lists.
3. CI gate and snapshot storage.
4. SMT-backed condition implication and cross-provider mode (separate design).

## 9. Open questions

1. What is the identity of a "baseline"? A policy file, a database root, or a
   cloud resource?
2. Should `different` be a blocking result or a review label?
3. Which wildcard syntax is authoritative for each provider, and how are
   service aliases handled?
4. How long should snapshots and findings be retained?
