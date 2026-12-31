# Risk detection: cross-cloud translation audit

Status: design proposal. Relates to the draft cross-cloud morph (PR #5).

## 1. Problem

The cross-cloud experiment translates an AWS tree into an Azure document through
neutral `{domain, verb}` atoms. Its own review already found the central risk:

> `ec2:DescribeTags` becomes `Microsoft.Compute/*/read`, which is much broader
> than the source permission.

That is a security problem, not a formatting problem. The audit layer should
answer:

- did the translation grant more than the source policy allowed?
- did it lose a restriction (condition, principal, resource scope, deny)?
- which permissions could not be mapped at all?
- which mappings are approximate and need human review?

The audit must never report "safe" when a mapping is missing or uncertain.

## 2. Inputs

- `source_tree`: the parsed source policy (e.g. AWS);
- `target_tree`: the parsed translated policy (e.g. Azure);
- `mapping`: the source-to-target vocabulary table used by the translator;
- optional `scope` metadata (account/subscription/project).

The target tree is parsed by the normal target parser, so the audit compares
semantics, not the translator's intermediate objects.

## 3. Mapping model

Each mapping entry should be explicit:

```python
@dataclass(frozen=True)
class Mapping:
    source: str                 # e.g. "ec2:DescribeTags"
    target: tuple[str, ...]     # e.g. ("Microsoft.Compute/*/read",)
    relation: str               # exact | over_broad | under_broad | unsupported
    confidence: str             # low | medium | high
    conditions: tuple[str, ...] # source conditions the mapping depends on
    notes: str
```

The relation is a claim about coverage:

- `exact`: source and target denote the same permission set;
- `over_broad`: target grants permissions the source did not;
- `under_broad`: target grants fewer permissions;
- `unsupported`: no safe mapping exists.

A mapping table is data, not code. It should be versioned and reviewable, and it
should never be extended silently by a translator.

## 4. Audit algorithm

1. Parse both policies into trees.
2. Expand each source atom to its mapped target atoms.
3. Build a "translated source" tree by replacing source atoms with their mapped
   targets. Mapping failures become explicit `unsupported` atoms.
4. Compare `target_tree` with `translated_source`:
   - `target ⊆ translated_source`: no target-only permission;
   - `translated_source ⊆ target`: no lost source permission;
   - both: exact for the mapped universe;
   - otherwise: over-broad / under-broad, with a witness.
5. If the atom sets cannot be aligned because of unsupported mappings, report
   `unknown` and list the unsupported atoms.
6. Run structural checks that Boolean comparison cannot express:
   - target deny vs source deny semantics;
   - conditions that were dropped or weakened;
   - principal and resource scope changes;
   - target evaluation rules that differ from source.

The result is a report, not a single pass/fail. A translation with one
`over_broad` mapping can still be useful if the over-broad permission is
reviewed and accepted.

## 5. Report

```json
{
  "source": "aws-ec2-readonly",
  "target": "azure-ec2-readonly",
  "result": "over_broad",
  "over_broad": [
    {"source": "ec2:DescribeTags", "target": ["Microsoft.Compute/*/read"],
     "confidence": "low", "note": "service-family mapping"}
  ],
  "under_broad": [],
  "unsupported": [],
  "dropped_conditions": ["aws:SourceIp"],
  "witness": {"Microsoft.Compute/*/read": true}
}
```

The report is the artifact a human reviews before accepting a migration. It
should be attached to the translation output and stored with the target
snapshot.

## 6. Example

For `examples/aws-ec2-readonly.json`:

- `ec2:Describe*` maps to `Microsoft.Compute/*/read` in the current experiment;
- the target is broader than the source action set;
- the audit should emit an `over_broad` entry with low confidence and require
  review;
- `Condition`, `Resource`, `NotAction`, and `Principal` losses should be listed
  separately, because a Boolean action comparison cannot see them.

## 7. Integration with the morph

The audit belongs next to the translation engine, not inside the target emitter:

```
src/risk/cross_cloud.py
  audit(source_tree, target_tree, mapping) -> CrossCloudReport
```

The translator should call the audit in "report only" mode and attach the result
to its output. A strict mode can reject `over_broad` mappings for CI. The audit
should reuse:

- `src/compare.py` for the Boolean part;
- the provider parsers for target trees;
- the mapping table from the cross-cloud work (PR #5), after it is upgraded from
  `{domain, verb}` to action/resource-level entries.

No database change is required for the first version; the report can be a JSON
artifact.

## 8. Conditions, principals, resources, and deny

These are the highest-risk gaps and should be explicit in the report:

- **Conditions**: a source condition that is dropped makes the target broader.
  An unchanged condition is not automatically safe if the target evaluates it
  differently.
- **Principals**: an Azure role definition has no principal; a role assignment
  does. The audit must state which layer is being compared.
- **Resources**: action-level equality does not imply resource-scope equality.
- **Deny**: AWS explicit deny and Azure deny assignments are different
  mechanisms. A set-algebra subset check is not enough; the target's evaluation
  order and scope must be modelled.

The first version should report these as `unsupported`/`unknown`, not silently
ignore them.

## 9. Tests

- exact mapping: translation is equivalent, no findings;
- over-broad mapping: `Microsoft.Compute/*/read` case is reported;
- under-broad mapping: missing permission is reported;
- unsupported mapping: result is `unknown`, never "safe";
- dropped condition: reported;
- deny mismatch: reported as unsupported;
- report JSON schema and CLI exit codes.

## 10. Phases

1. Mapping table and action-level containment; audit CLI on two parsed trees.
2. Attach the report to the translator output and a strict CI mode.
3. Condition/principal/resource loss detection.
4. Deny-semantics modelling and SMT-backed predicate comparison.

## 11. Open questions

1. Who owns the mapping table, and how are changes reviewed?
2. Is an over-broad mapping ever acceptable without human review?
3. How should the audit represent a target that has no equivalent deny
   mechanism?
4. Should the audit compare source and target in a common neutral vocabulary, or
   translate source into the target vocabulary?
