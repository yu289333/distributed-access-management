# Risk detection: static policy scan

Status: design proposal. No implementation yet.

## 1. Problem

The repository already normalizes AWS, Azure, and GCP policies into one tree of
AND/OR/NOT nodes with leaf predicates. That tree is enough to answer a class of
policy-level questions without calling a cloud API:

- does a statement allow every action or every resource?
- is a sensitive action allowed without a condition?
- is a principal public?
- is a privilege-escalation action present?
- is there an allow without a corresponding deny?

These are static findings. They are evidence for review, not proof that a
resource is exposed.

## 2. Scope

In scope:

- one or more parsed trees, plus an optional policy identifier and metadata;
- deterministic rules over the tree structure and leaf expressions;
- severity, confidence, evidence, and a stable node path;
- a CLI and a JSON result format.

Out of scope for the first version:

- runtime identity/resource context (who is assigned the role, what the role can
  reach);
- usage logs and unused-permission analysis;
- automatic remediation;
- a single numeric risk score.

Those require additional data and should be separate layers.

## 3. Architecture

```
src/risk/
  __init__.py
  models.py       Finding, Severity, Confidence
  paths.py        stable node paths
  rules.py        provider-agnostic rules
  providers.py    provider-specific hints (action names, condition keys)
  scan.py         tree traversal and rule dispatch
  cli.py          python -m src.risk scan
```

`scan(tree, config=None) -> list[Finding]` is the main entry point. Rules are
small callables with a shared context; a rule may be provider-specific but the
finding model is provider-neutral.

## 4. Rule contract

```python
@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str          # info, low, medium, high, critical
    confidence: str        # low, medium, high
    node: str              # stable path such as root/children[0]/children[1]
    message: str
    evidence: dict
    provider: str | None = None
    policy: str | None = None

class Rule(Protocol):
    id: str
    def check(self, tree, context) -> Iterable[Finding]: ...
```

Rules must be deterministic and side-effect free. Every finding carries the
smallest evidence needed to reproduce it (the leaf expression or the operator
path), not a copy of the whole policy.

## 5. Initial rules

| Rule | What it detects | Default severity | Confidence |
|---|---|---|---|
| `wildcard-action` | `Action: "*"`, `s3:*`, or `NotAction` with a broad effect | high | high |
| `wildcard-resource` | `Resource: "*"` on an allow statement | high | medium |
| `public-principal` | `Principal: "*"` or `AWS: "*"` | critical | high |
| `sensitive-without-condition` | a configured sensitive action allowed with no condition | high | medium |
| `privilege-escalation-action` | `iam:CreatePolicyVersion`, `iam:PassRole`, `roleAssignments/write`, `setIamPolicy`, etc. | high | medium |
| `allow-without-deny` | a broad allow with no deny group | medium | low |
| `not-action` | `NotAction` used in an allow statement | medium | medium |
| `unconditional-resource-write` | write action on `*` without a condition | high | medium |

Severity is a policy judgement; confidence says how sure the rule is that the
pattern means what it appears to mean. Keeping them separate avoids a single
score that hides uncertainty.

The sensitive-action and privilege-escalation lists must be configuration, not
hard-coded provider strings. A default list can live in `config/risk.yaml`
(or a Python constant) and can be extended per deployment.

## 6. Reading the tree

The scanner needs a small amount of provider-aware interpretation:

- AWS deny is represented as `AND(OR(allows), NOT(OR(denies)))`; the scanner
  must identify the allow and deny operands instead of treating the root as a
  flat allow.
- Azure role definitions store one leaf per permission array; Azure Policy
  definitions store `if`/`then` subtrees.
- GCP bindings and Unified Access Policy rules keep their effect and order in
  the tree.

A shared helper should return, for each node, one of: allow group, deny group,
statement, leaf, or condition. Rules then only inspect the smallest node they
need. This helper is also useful for semantic diff and should not live inside a
single provider module.

## 7. Output

```json
{
  "policy": "aws-s3-deny-except-bucket",
  "provider": "AWS",
  "findings": [
    {
      "rule": "wildcard-resource",
      "severity": "high",
      "confidence": "medium",
      "node": "root/children[0]/children[1]/children[2]",
      "message": "Allow statement applies to every resource",
      "evidence": {"Resource": "*"}
    }
  ]
}
```

The CLI is `python -m src.risk scan tree.json [--config risk.yaml]`. Exit code
0 means no findings, 1 means findings were produced, 2 means the input could not
be scanned. The JSON form is the primary interface; a human-readable table can
be added later.

## 8. Storage (later)

A later phase can persist findings:

```sql
CREATE TABLE risk_finding (
    id serial primary key,
    policy_id integer references policy(id),
    rule text not null,
    severity text not null,
    confidence text not null,
    node text not null,
    message text not null,
    evidence jsonb,
    detected_at timestamptz not null default now()
);
```

The table is intentionally separate from the policy tree: findings are derived
data and can be regenerated. A scan should be idempotent per `(policy, rule,
node)` to avoid duplicates.

## 9. Tests

- table-driven tests for each rule, with one positive and one negative example;
- a wildcard action constrained by a condition must not produce
  `sensitive-without-condition`;
- AWS deny-only and allow+deny examples;
- Azure role and Azure Policy examples;
- GCP bindings and Unified Access Policy examples;
- stable node paths across a round trip;
- CLI exit codes and JSON schema.

## 10. Phases

1. Rule model, path helper, wildcard/public-principal/sensitive-action rules,
   CLI and tests.
2. `risk_finding` table, an HTTP endpoint, and scan history.
3. Identity/resource/usage context for effective-permission and unused-access
   findings.

## 11. Open questions

1. Which sensitive-action list is authoritative, and who owns it?
2. Should a finding on an allow statement suppressed by a deny be reported?
3. Should the scanner use CEL evaluation for conditions, or only inspect their
   structure in the first version?
4. Is a per-policy scan enough, or does the first version need a
   baseline/comparison mode? (See the semantic-diff design.)
