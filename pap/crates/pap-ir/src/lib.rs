//! Neutral policy IR for the PAP.
//!
//! Layer 1 of the PAP design separates:
//!
//! * **rule composition** — [`Policy::combiner`] plus per-[`Rule`] [`RuleEffect`];
//! * **set logic** — [`NodeKind::And`] / [`NodeKind::Or`] / [`NodeKind::Not`];
//! * **dimensions** — every leaf is tagged with a [`Dimension`]
//!   (`Principal`, `Action`, `Resource`, `Condition`, `Scope`).
//!
//! Every node keeps a JSON Pointer back into the provider document and an
//! [`ImportStatus`]. Condition leaves additionally keep the native
//! `condition_raw` / `condition_raw_type` / `condition_json` / `condition_cel`
//! tuple from the author's existing schema.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

/// Version tag carried by serialized [`Policy`] documents.
pub const IR_VERSION: &str = "pap.ir/v1";

/// Cloud provider a policy document came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    Aws,
    Azure,
    Gcp,
}

impl Provider {
    pub fn as_str(self) -> &'static str {
        match self {
            Provider::Aws => "aws",
            Provider::Azure => "azure",
            Provider::Gcp => "gcp",
        }
    }
}

/// How a policy combines its rules.
///
/// This is deliberately separate from the `AND`/`OR`/`NOT` set logic inside a
/// rule: for example AWS IAM statements are `DenyOverrides`, while each
/// statement body is a conjunction of dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Combiner {
    DenyOverrides,
    PermitOverrides,
    FirstApplicable,
}

/// Effect of one rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleEffect {
    Permit,
    Deny,
}

/// IAM dimension a leaf belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dimension {
    Principal,
    Action,
    Resource,
    Condition,
    Scope,
}

/// How completely an importer understood a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportStatus {
    #[default]
    Supported,
    Partial,
    Opaque,
}

impl ImportStatus {
    /// Combine two statuses, keeping the least-understood one.
    pub fn worst(self, other: Self) -> Self {
        match (self, other) {
            (ImportStatus::Opaque, _) | (_, ImportStatus::Opaque) => ImportStatus::Opaque,
            (ImportStatus::Partial, _) | (_, ImportStatus::Partial) => ImportStatus::Partial,
            _ => ImportStatus::Supported,
        }
    }

    pub fn is_supported(self) -> bool {
        self == ImportStatus::Supported
    }
}

/// Translation fidelity classification (used by converters in Phase 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fidelity {
    Exact,
    Broader,
    Narrower,
    Unsupported,
    Unknown,
}

/// Severity of an import diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

/// Non-fatal note attached to a node, rule, or policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub code: String,
    pub severity: Severity,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fidelity: Option<Fidelity>,
}

impl Diagnostic {
    pub fn warning(
        code: impl Into<String>,
        message: impl Into<String>,
        pointer: Option<String>,
    ) -> Self {
        Self {
            code: code.into(),
            severity: Severity::Warning,
            message: message.into(),
            pointer,
            fidelity: None,
        }
    }

    pub fn with_fidelity(mut self, fidelity: Fidelity) -> Self {
        self.fidelity = Some(fidelity);
        self
    }
}

/// Metadata about the imported document (not the policy semantics).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SourceInfo {
    /// Importer format identifier, e.g. `aws_iam_policy` or `azure_rbac_role`.
    pub format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Provider-specific detail column, e.g. `arn:aws` or
    /// `Microsoft.Authorization/roleDefinitions`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Wrapper keys traversed before reaching the policy document, outermost
    /// first (e.g. `["PolicyVersion", "Document"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wrappers: Vec<String>,
}

/// A single imported policy document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Policy {
    pub ir_version: String,
    pub provider: Provider,
    pub source: SourceInfo,
    pub combiner: Combiner,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub status: ImportStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<Diagnostic>,
}

impl Policy {
    pub fn new(
        provider: Provider,
        source: SourceInfo,
        combiner: Combiner,
        rules: Vec<Rule>,
    ) -> Self {
        let status = rules
            .iter()
            .map(|rule| rule.status)
            .fold(ImportStatus::Supported, ImportStatus::worst);
        Self {
            ir_version: IR_VERSION.to_string(),
            provider,
            source,
            combiner,
            rules,
            status,
            diagnostics: Vec::new(),
        }
    }
}

/// One rule: an effect plus a set-logic body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    /// Statement `Sid`, Azure role name, policy rule id, etc.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub effect: RuleEffect,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointer: Option<String>,
    #[serde(default)]
    pub status: ImportStatus,
    pub body: Node,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<Diagnostic>,
}

/// A node of the set-logic tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Node {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointer: Option<String>,
    #[serde(default)]
    pub status: ImportStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<Diagnostic>,
    pub kind: NodeKind,
}

/// Set-logic operator or a dimensional leaf.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NodeKind {
    And { children: Vec<Node> },
    Or { children: Vec<Node> },
    Not { child: Box<Node> },
    Leaf(Leaf),
}

impl Node {
    pub fn new(kind: NodeKind, pointer: Option<String>) -> Self {
        Self {
            pointer,
            status: ImportStatus::Supported,
            diagnostics: Vec::new(),
            kind,
        }
    }

    pub fn leaf(leaf: Leaf, pointer: Option<String>) -> Self {
        Self::new(NodeKind::Leaf(leaf), pointer)
    }

    /// Build an AND node; status is the worst status of its children.
    pub fn and(children: Vec<Node>, pointer: Option<String>) -> Self {
        let status = worst_status(children.iter().map(|child| child.status));
        Self {
            pointer,
            status,
            diagnostics: Vec::new(),
            kind: NodeKind::And { children },
        }
    }

    /// Build an OR node; status is the worst status of its children.
    pub fn or(children: Vec<Node>, pointer: Option<String>) -> Self {
        let status = worst_status(children.iter().map(|child| child.status));
        Self {
            pointer,
            status,
            diagnostics: Vec::new(),
            kind: NodeKind::Or { children },
        }
    }

    /// Build a NOT node; status follows its single child.
    pub fn not(child: Node, pointer: Option<String>) -> Self {
        let status = child.status;
        Self {
            pointer,
            status,
            diagnostics: Vec::new(),
            kind: NodeKind::Not {
                child: Box::new(child),
            },
        }
    }

    pub fn with_status(mut self, status: ImportStatus) -> Self {
        self.status = status;
        self
    }

    pub fn with_diagnostics(mut self, diagnostics: Vec<Diagnostic>) -> Self {
        self.diagnostics.extend(diagnostics);
        self
    }

    /// Recompute this node's status bottom-up. Explicit statuses on leaves are
    /// preserved; group nodes take the worst status of their children.
    pub fn finalize(self) -> Self {
        let Node {
            pointer,
            status,
            diagnostics,
            kind,
        } = self;
        match kind {
            NodeKind::And { children } => {
                let children: Vec<Node> = children.into_iter().map(Node::finalize).collect();
                let status = status.worst(worst_status(children.iter().map(|child| child.status)));
                Node {
                    pointer,
                    status,
                    diagnostics,
                    kind: NodeKind::And { children },
                }
            }
            NodeKind::Or { children } => {
                let children: Vec<Node> = children.into_iter().map(Node::finalize).collect();
                let status = status.worst(worst_status(children.iter().map(|child| child.status)));
                Node {
                    pointer,
                    status,
                    diagnostics,
                    kind: NodeKind::Or { children },
                }
            }
            NodeKind::Not { child } => {
                let child = child.finalize();
                let status = status.worst(child.status);
                Node {
                    pointer,
                    status,
                    diagnostics,
                    kind: NodeKind::Not {
                        child: Box::new(child),
                    },
                }
            }
            NodeKind::Leaf(_) => Node {
                pointer,
                status,
                diagnostics,
                kind,
            },
        }
    }

    /// Visit this node and all descendants in pre-order.
    pub fn visit<F: FnMut(&Node)>(&self, visitor: &mut F) {
        visitor(self);
        match &self.kind {
            NodeKind::And { children } | NodeKind::Or { children } => {
                for child in children {
                    child.visit(visitor);
                }
            }
            NodeKind::Not { child } => child.visit(visitor),
            NodeKind::Leaf(_) => {}
        }
    }

    pub fn is_leaf(&self) -> bool {
        matches!(self.kind, NodeKind::Leaf(_))
    }
}

fn worst_status<I: IntoIterator<Item = ImportStatus>>(statuses: I) -> ImportStatus {
    statuses
        .into_iter()
        .fold(ImportStatus::Supported, ImportStatus::worst)
}

/// A dimensional leaf. The serde tag is the dimension name, so every leaf in
/// the serialized IR is explicitly tagged (`principal`, `action`, `resource`,
/// `condition`, `scope`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "dimension", rename_all = "snake_case")]
pub enum Leaf {
    Principal { principals: PrincipalSet },
    Action { values: Vec<String> },
    Resource { values: Vec<String> },
    Scope { values: Vec<String> },
    Condition(ConditionLeaf),
}

impl Leaf {
    pub fn action(values: Vec<String>) -> Self {
        Leaf::Action { values }
    }

    pub fn resource(values: Vec<String>) -> Self {
        Leaf::Resource { values }
    }

    pub fn scope(values: Vec<String>) -> Self {
        Leaf::Scope { values }
    }

    pub fn principal(principals: PrincipalSet) -> Self {
        Leaf::Principal { principals }
    }

    pub fn condition(condition: ConditionLeaf) -> Self {
        Leaf::Condition(condition)
    }

    pub fn dimension(&self) -> Dimension {
        match self {
            Leaf::Principal { .. } => Dimension::Principal,
            Leaf::Action { .. } => Dimension::Action,
            Leaf::Resource { .. } => Dimension::Resource,
            Leaf::Scope { .. } => Dimension::Scope,
            Leaf::Condition(_) => Dimension::Condition,
        }
    }
}

/// AWS-style principal set: either `"*"` (any) or a map of principal type
/// (`AWS`, `Service`, `Federated`, ...) to values.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PrincipalSet {
    #[serde(default)]
    pub any: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub entries: BTreeMap<String, Vec<String>>,
}

impl PrincipalSet {
    pub fn any() -> Self {
        Self {
            any: true,
            entries: BTreeMap::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        !self.any && self.entries.is_empty()
    }
}

/// AWS IAM condition operators recognized by the importer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionOperator {
    StringEquals,
    StringNotEquals,
    StringEqualsIgnoreCase,
    StringNotEqualsIgnoreCase,
    StringLike,
    StringNotLike,
    NumericEquals,
    NumericNotEquals,
    NumericLessThan,
    NumericLessThanEquals,
    NumericGreaterThan,
    NumericGreaterThanEquals,
    DateEquals,
    DateNotEquals,
    DateLessThan,
    DateLessThanEquals,
    DateGreaterThan,
    DateGreaterThanEquals,
    Bool,
    BinaryEquals,
    IpAddress,
    NotIpAddress,
    ArnEquals,
    ArnLike,
    ArnNotEquals,
    ArnNotLike,
    Null,
    /// Not a known AWS condition operator; kept verbatim in `operator`.
    Opaque,
}

/// Set-qualifier prefix and/or `IfExists` suffix on an AWS condition operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionModifier {
    #[default]
    None,
    IfExists,
    ForAllValues,
    ForAnyValue,
    ForAllValuesIfExists,
    ForAnyValueIfExists,
}

/// One AWS `Condition` entry: a single `(operator, key)` pair and its values.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConditionLeaf {
    /// Operator exactly as written, including modifiers.
    pub operator: String,
    pub base_operator: ConditionOperator,
    #[serde(default)]
    pub modifier: ConditionModifier,
    /// Condition key, e.g. `aws:RequestTag/Department`.
    pub key: String,
    /// Values exactly as written in the source document.
    pub values: Vec<JsonValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition_raw: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition_raw_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition_json: Option<JsonValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition_cel: Option<String>,
}

impl ConditionLeaf {
    /// Whether Phase 2 can represent this predicate without loss given the
    /// importer's current knowledge.
    pub fn support_status(&self) -> ImportStatus {
        if self.base_operator == ConditionOperator::Opaque {
            return ImportStatus::Opaque;
        }
        if self.modifier != ConditionModifier::None
            || matches!(
                self.base_operator,
                ConditionOperator::StringLike
                    | ConditionOperator::StringNotLike
                    | ConditionOperator::ArnLike
                    | ConditionOperator::ArnNotLike
            )
        {
            return ImportStatus::Partial;
        }
        ImportStatus::Supported
    }
}

/// Escape one JSON Pointer reference token (RFC 6901).
pub fn escape_pointer_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

/// Append one reference token to a JSON Pointer (empty base means document root).
pub fn join_pointer(base: &str, token: &str) -> String {
    let escaped = escape_pointer_token(token);
    if base.is_empty() {
        format!("/{escaped}")
    } else {
        format!("{base}/{escaped}")
    }
}

/// Append a sequence of reference tokens to a JSON Pointer.
pub fn pointer(base: &str, tokens: &[&str]) -> String {
    tokens
        .iter()
        .fold(base.to_string(), |acc, token| join_pointer(&acc, token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointer_escaping_follows_rfc6901() {
        assert_eq!(join_pointer("", "Statement"), "/Statement");
        assert_eq!(join_pointer("/Statement", "0"), "/Statement/0");
        assert_eq!(
            join_pointer(
                "/Statement/0/Condition/StringEquals",
                "aws:RequestTag/Department"
            ),
            "/Statement/0/Condition/StringEquals/aws:RequestTag~1Department"
        );
        assert_eq!(
            pointer("", &["Statement", "0", "Condition", "a~b", "c/d"]),
            "/Statement/0/Condition/a~0b/c~1d"
        );
    }

    #[test]
    fn status_worst_orders_supported_partial_opaque() {
        use ImportStatus::*;
        assert_eq!(Supported.worst(Partial), Partial);
        assert_eq!(Partial.worst(Opaque), Opaque);
        assert_eq!(Opaque.worst(Supported), Opaque);
        assert_eq!(Supported.worst(Supported), Supported);
    }

    #[test]
    fn serde_round_trip_preserves_leaf_shape() {
        let tree = Node::and(
            vec![
                Node::leaf(
                    Leaf::action(vec!["s3:GetObject".into()]),
                    Some("/Statement/0/Action".into()),
                ),
                Node::leaf(
                    Leaf::condition(ConditionLeaf {
                        operator: "StringEquals".into(),
                        base_operator: ConditionOperator::StringEquals,
                        modifier: ConditionModifier::None,
                        key: "aws:RequestedRegion".into(),
                        values: vec![JsonValue::String("us-east-1".into())],
                        condition_raw: Some(
                            r#"{"StringEquals":{"aws:RequestedRegion":"us-east-1"}}"#.into(),
                        ),
                        condition_raw_type: Some("json".into()),
                        condition_json: Some(serde_json::json!({
                            "StringEquals": {"aws:RequestedRegion": "us-east-1"}
                        })),
                        condition_cel: None,
                    }),
                    Some("/Statement/0/Condition/StringEquals/aws:RequestedRegion".into()),
                ),
            ],
            Some("/Statement/0".into()),
        );
        let json = serde_json::to_string(&tree).unwrap();
        assert!(json.contains(r#""type":"and""#));
        assert!(json.contains(r#""dimension":"condition""#));
        assert!(json.contains(r#""dimension":"action""#));
        let back: Node = serde_json::from_str(&json).unwrap();
        assert_eq!(back, tree);
        assert_eq!(back.status, ImportStatus::Supported);
    }
}
