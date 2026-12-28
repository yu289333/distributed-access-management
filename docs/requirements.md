# Requirements

The goal is to create a distributed access manager (DAM) to be deployed by us as a SaaS application and used by enterprises to meet security challenges in the AI era. The tenant application for each enterprise is a policy administration point (PAP) application. In the AI era, security guardrails are needed in every IT component in the form of access policies and network security group or firewall rules. To accomplish a task, not only the IT components within a user's organization or personal device require access policies, but also network components in the cloud require firewall rules, and AI models and agents all require access policies.

## Use cases and features of each tenant application

- **Take in and design security guardrails** When a human user describes an intended accomplishment or task, the policy administration point (PAP) shall compile the needed security guardrails as access policies and network-security-group or firewall rules for all the components needed for the accomplishment or task. The firewall rules may cover 6 network layers if we consider access policies as the rules at the application layer.
- **Import access policies from existing systems** The system can import access policies from existing components such as AWS, Azure and GCP, and can port the policies from one type of component to other components of the same type. Identify any conditions or rules whose meaning the target cannot express exactly.
- **Improve guardrails by human admins** Policies and firewall rules may be inspected by human admins for improvement. DAM should be able to compare the guardrails and determine which is tighter than the other and pick out their differences.
- **Distribute guardrails to other PAPs** A group of policies may be distributed to the PAPs of different platforms. For example, the AWS IAM policies may be distributed to the accounts of an enterprise via AWS API or portal. 
- **Distribute guardrails to IT components** The tenant PAP of an enterprise may distribute the access policies and firewall rules the policy-decision points (PDPs), which may distribute relevant policies and rules to IT components -- policy enforcement points (PEPs). The distribution may be active -- via the components' APIs. Most likely, the PDPs need to answer PEPs' authorization queries via standard protocols such as OAuth.
- **Improve security monitoring by referencing security guardrails to improve monitoring** Component access and network events may be monitored against guardrails defined in DAM. A violation of the guardrails may indicate a security attack and may also indicate overly tight guardrails.
- **Improve guardrails through monitoring**  Anomalies in successful accesses or permitted network events may indicate overly permissive guardrails. Legitimate activities may be denied by erroneous guardrails.
- **Interoperability** The PAP and PDPs of an enterprise should be interoperable with those of service providers, including AI service providers.

## Design difficulties and considerations

- Most of the design complexity is on the PAPs. The design of a PAP should have a modular design so that the modules can be reused.
- Having a core intermediate representation of policies is challenging that allows compare policies for quivalent, More Permissive (superset), Less Permissive (subset), or Incomparable (returning counterexample witnesses where they differ) properties. AWS Cedar may serve as a good open-source module for the purpose and beyond.
- Vocabulary conversion may be domain specific and may be left to specific domain design. A domain based vocabulary is needed. AWS Cedar or other sources may be considered.
- Cedar uses DSL to represent policies.
- Application or platform-specific transilars may be needed to convert between DSL and others.
