# Claude's Review of the Unified PAP Diagrams

**Reviewed:** `docs/architecture.svg`, `docs/pap_design.svg` (branch `design-20261128`, commit `d89002e`), against `docs/requirements.md`.
**Date:** 2026-12-31

## 1. Summary

The two diagrams are consistent with each other and with the requirements. I found no major architectural disagreement with them, nor with the earlier `architecture_claude.svg` and `pap_claude.svg`, which they largely subsume. I recommend adopting them as the baseline after the fixes below.

Comments on `pap/DESIGN_PLAN.md`, including the opinion on Rust, are in [`pap/plan_claude_opinion.md`](../pap/plan_claude_opinion.md).

## 2. `architecture.svg`

**Strengths**

- The three agreed interfaces are separated cleanly: PAP-PAP policy exchange, PDP-PDP federated decisions, PEP-PEP runtime traffic.
- Authority stays with the owner of each domain.
- The PAP is explicitly never on the request path.
- The monitoring loop returns drafts to the tenant PAP rather than pushing changes.
- Component API paths (dashed) are shown separately from decision paths.

**Defects**

- The Core Policy IR strip at the bottom renders literal backticks.
- The rotated "Direct component APIs" label crosses the Enterprise Environment subtitle.
- The diagram says exports pass the release gate "with its Cedar verdict and loss/waiver report", but does not say what blocks. See `pap/plan_claude_opinion.md` 1.7.

## 3. `pap_design.svg`

**Strengths**

- The five layers are independently testable.
- The "Emit -> Re-import -> Verify" lane runs from the release gate back to the translators. The Gemini version bypassed the gate, and this one does not.
- "Timeout always yields Unknown, never a false equivalence proof" is the right rule.
- Shared platform services are drawn once rather than per module.

**Defects**

- Layer 2 text is clipped. The Platform Translators card cuts off the first bullet and the "Unsupported" label.
- The Domain Vocabulary card runs past the right edge of the 1600px canvas.
- "Human accomplishment goal in" in the Task Intent Compiler is a truncated sentence.
- Backticks render literally (32 occurrences).
- Layer 3 shows Neutral Policy Tree, CEL leaves and Cedar side by side without saying which is the source of truth. See `pap/plan_claude_opinion.md` 1.2.

## 4. Suggested next steps

1. Fix the SVG defects listed above.
2. Update the release gate wording in `architecture.svg` to match the plan's rule (see `pap/plan_claude_opinion.md` 1.7).
3. State the single source of truth for conditions in `pap_design.svg` layer 3 (see 1.2 there).
