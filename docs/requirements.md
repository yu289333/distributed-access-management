# Requirements

The goal is to create a distributed access manager (DAM) to be used by an enterprise or a service provider to meet security challenges in the AI era. In the AI era, to accomplish a task, not only the IT components within a user's organization or personal device require access policies as guardrails, but also network components in the cloud require firewall rules, and AI models and agents all require access policies. The DAM may be an application serving one enterprise or a SaaS product serving many enterprises.

## Use cases and features

1. **Take in and design security guardrails** When a human user describes an intended accomplishment or task, the policy administration point (PAP) shall compile its security guardrails as access policies and network-security-group or firewall rules for all the components needed for the accomplishment or task.
2. **Import access policies from existing systems** The system can import access policies from existing components such as AWS, Azure and GCP, and can port the policies from one type of components to other components of the same type. Identify any conditions or rules whose meaning the target cannot express exactly.
3. **Reference security guardrails to improve monitoring** Component access and network events may be monitored against existing guardrails. A violation of the guardrails may indicate a security attack and may also indicate an overly tight guardrails. Anomolies in successful accesses or permitted network events may indicate overly permissible guardrails.
4. **Improve guardrails from monitoring** Store an imported policy tree in PostgreSQL, edit it through a graphical interface and export the result to the original provider or another target.
3. **Compare two policies.** Determine whether they grant equivalent access within a shared scope. Identify access included only by the first policy and access included only by the second. Show which source subtrees account for the differences and identify any relationship that remains unresolved.

## Design considerations

- Represent each policy as a tree. Leaves define sets and internal nodes combine them through intersection, union and complement. Keep the in-memory and stored representations consistent.
- Preserve each leaf's source condition in `condition_raw` and its format in `condition_raw_type`. Use `condition_json` for an optional decoded JSON value and `condition_cel` for an optional CEL translation.
- Use a shared vocabulary to map principals, actions, resources and context across providers. Document the scope in which each mapping holds.
- Keep provider-specific parsing and export in provider modules. Share format conversion, tree reduction and comparison across providers.
- Reduce a derived tree from the leaves up. Collapse singleton intersections and unions, preserve unary complement and choose reproducibly among equivalent local reductions. The [earlier reduction example](requirements261211.md#3-canonical-tree-ideas) illustrates the preference for fewer children and then smaller depth.
- Compare leaf-defined sets symbolically without requiring a sample request. Different tree shapes can describe the same set. Distinguish differences in source structure from proven differences in access.
