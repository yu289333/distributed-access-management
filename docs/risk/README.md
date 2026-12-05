# Risk detection designs

Status: proposals on the `design-20261128` branch. No implementation yet.

These notes apply the normalized policy tree to risk detection. They are split
because the three problems have different inputs and different failure modes.

| Design | Question | Inputs | First deliverable |
|---|---|---|---|
| [Static scan](01-static-scan.md) | Does a single policy contain risky patterns? | one tree | rule scanner + CLI |
| [Semantic diff](02-semantic-diff.md) | Did a policy change broaden or narrow the effective permissions? | baseline + current tree | diff CLI and CI gate |
| [Cross-cloud audit](03-cross-cloud-audit.md) | Did a migration grant more than the source policy? | source + target tree + mapping | migration report |

## What they share

- the tree format from `src/tree.py`;
- the Boolean comparison proposed in PR #9 (`src/compare.py`);
- provider parsers and the database writer;
- a `Finding`/report model with evidence and confidence.

## What they do not claim

None of these designs is a runtime exposure assessment. A policy-level finding
does not prove that a principal can reach a resource. Identity assignments,
resource policies, permission boundaries, organization policies, and actual
usage are separate layers.

## Suggested order

1. Static scan: independent of baseline data, useful on its own.
2. Semantic diff: reuses the comparison tool and gives the highest signal for
   review and drift.
3. Cross-cloud audit: depends on a real vocabulary mapping, which is still the
   open problem in PR #5.

## Relationship to `design-20261128`

The risk designs operate on the logical tree. They do not depend on whether leaf
definitions live in `policy` or in a future `setDefinition` table. If the schema
is split, the scanner should read through the same tree loader used by the rest
of the code.
