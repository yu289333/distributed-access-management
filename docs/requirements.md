# Requirements

The goal is to share security policies across applications and providers. The [December 11, 2026 requirements](requirements261211.md) preserve the earlier design discussion.

## Use cases

1. **Convert a policy.** Import a policy from AWS, Azure, GCP or another source and export it in a target provider's format. Identify any conditions or rules whose meaning the target cannot express exactly.
2. **Edit a policy.** Store an imported policy tree in PostgreSQL, edit it through a graphical interface and export the result to the original provider or another target.
3. **Compare two policies.** Determine whether they grant equivalent access within a shared scope. Identify access included only by the first policy and access included only by the second. Show which source subtrees account for the differences and identify any relationship that remains unresolved.

## Design considerations

- Represent each policy as a tree. Leaves define sets and internal nodes combine them through intersection, union and complement. Keep the in-memory and stored representations consistent.
- Preserve each leaf's source condition in `condition_raw` and its format in `condition_raw_type`. Use `condition_json` for an optional decoded JSON value and `condition_cel` for an optional CEL translation.
- Use a shared vocabulary to map principals, actions, resources and context across providers. Document the scope in which each mapping holds.
- Keep provider-specific parsing and export in provider modules. Share format conversion, tree reduction and comparison across providers.
- Reduce a derived tree from the leaves up. Collapse singleton intersections and unions, preserve unary complement and choose reproducibly among equivalent local reductions. The [earlier reduction example](requirements261211.md#3-canonical-tree-ideas) illustrates the preference for fewer children and then smaller depth.
- Compare leaf-defined sets symbolically without requiring a sample request. Different tree shapes can describe the same set. Distinguish differences in source structure from proven differences in access.
