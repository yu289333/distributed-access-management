# Requirements

The goal is to create a distributed access manager (DAM) to be deployed by a SaaS provider and used by enterprises to meet security challenges in the AI era. In the AI era, security guardrails are needed in every IT component in the form of access policies and network security group or firewall rules. To accomplish a task, not only the IT components within a user's organization or personal device require access policies, but also network components in the cloud require firewall rules, and AI models and agents all require access policies.

## Use cases and features

- **Take in and design security guardrails** When a human user describes an intended accomplishment or task, the policy administration point (PAP) shall compile the needed security guardrails as access policies and network-security-group or firewall rules for all the components needed for the accomplishment or task. The firewall rules may cover 6 network layers if we consider access policies as the rules at the application layer.
- **Import access policies from existing systems** The system can import access policies from existing components such as AWS, Azure and GCP, and can port the policies from one type of component to other components of the same type. Identify any conditions or rules whose meaning the target cannot express exactly.
- **Improve guardrails by human admins** Policies and firewall rules may be inspected by human admins for improvement. DAM should be able to compare the guardrails on which is tighter than the other and pick out their differences.
- **Distribute guardrails to components** Every type of component has its own protocol or method to receive policies and rules. Either the PAP of an enterprise can accommodate the protocols and methods, or the PDPs can respond to the components' authorization queries. 
- **Improve security monitoring by referencing security guardrails to improve monitoring** Component access and network events may be monitored against guardrails defined in DAM. A violation of the guardrails may indicate a security attack and may also indicate overly tight guardrails.
- **Improve guardrails through monitoring**  Anomalies in successful accesses or permitted network events may indicate overly permissive guardrails. Legitimate activities may be denied by erroneous guardrails.
- **Distribute guardrails to IT components** The PAP of an enterprise may distribute the access policies and firewall rules the policy-decision points (PDPs), which may distribute relevant policies and rules to IT components -- policy enforcement points (PEPs). The distribution may be active -- via the components' APIs. Most likely, the PDPs need to answer PEPs' authorization queries via standard protocols such as OAuth.
- **Interoperability** The PAP and PDPs of an enterprise must be interoperable with those of service providers, including AI service providers.

## Design difficulties and considerations

- DAM should have a modular design so that the modules can be re-used.
- How to make policies and rules comparable and convertible from one format to another for distribution and presentation is difficult. Finding a neutral or canonical policy format is important. One option is to represent policies as trees of set operations.
- Represent each policy as a tree. Leaves define sets and internal nodes combine them through intersection, union, and complement. Keep the in-memory and stored representations consistent.
- Preserve each leaf's source condition in `condition_raw` and its format in `condition_raw_type`. Use `condition_json` for an optional decoded JSON value and `condition_cel` for an optional CEL translation.
- Use a shared vocabulary to map principals, actions, resources and context across providers. Document the scope in which each mapping holds.
- Keep provider-specific parsing and export in provider modules. Share format conversion, tree reduction and comparison across providers.
- Reduce a derived tree from the leaves up. Collapse singleton intersections and unions, preserve unary complement and choose reproducibly among equivalent local reductions. The [earlier reduction example](requirements261211.md#3-canonical-tree-ideas) illustrates the preference for fewer children and then smaller depth.
- Compare leaf-defined sets symbolically without requiring a sample request. Different tree shapes can describe the same set. Distinguish differences in source structure from proven differences in access.
- Many policies have "Allow" and "Deny" rules. "Allow" is equivalent to an "OR" operation. "Deny" is equivalent to a "NOT-OR" operation. "Allow" and "Deny" may be preserved as shorthands for "OR" and "NOT-OR" operations.
