//! Azure RBAC role definition and deny assignment importer.
//!
//! Semantics modelled:
//!
//! * one role definition is a single `permit` rule (`Combiner::PermitOverrides`);
//! * each permission block grants `(actions − notActions) ∪ (dataActions −
//!   notDataActions)`, represented as `OR` of `AND(positive, NOT(negative))`;
//! * multiple permission blocks are unioned (`OR`);
//! * `assignableScopes` become a `scope` leaf conjuncted with the permission
//!   set;
//! * a deny assignment is a `deny` rule over the deny principals (minus
//!   `excludePrincipals`), its permission set, and scope.
//!
//! Azure Policy `policyDefinitions` / `policyAssignments` are not part of this
//! slice and return an explicit error instead of being silently dropped.

use std::collections::BTreeMap;

use pap_ir::{
    join_pointer, Combiner, ConditionLeaf, ConditionModifier, ConditionOperator, Diagnostic,
    Fidelity, ImportStatus, Leaf, Node, Policy, PrincipalSet, Provider, Rule, RuleEffect,
    SourceInfo,
};
use serde_json::{json, Map, Value as JsonValue};

use crate::error::{invalid, ImportError};
use crate::json::parse_json_unique;

pub const RBAC_FORMAT: &str = "azure_rbac_role";
pub const DENY_ASSIGNMENT_FORMAT: &str = "azure_deny_assignment";
pub const RBAC_DETAIL: &str = "Microsoft.Authorization/roleDefinitions";
pub const DENY_ASSIGNMENT_DETAIL: &str = "Microsoft.Authorization/denyAssignments";

/// Options for [`parse_policy_with`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AzureImportOptions {
    pub name: Option<String>,
}

/// Parse an Azure RBAC document with default options.
pub fn parse_policy(source: &str) -> Result<Policy, ImportError> {
    parse_policy_with(source, AzureImportOptions::default())
}

/// Parse an Azure RBAC document as JSON text.
pub fn parse_policy_with(source: &str, options: AzureImportOptions) -> Result<Policy, ImportError> {
    let value = parse_json_unique(source)?;
    parse_policy_value(&value, options)
}

/// Parse an already-decoded Azure RBAC JSON value.
pub fn parse_policy_value(
    value: &JsonValue,
    options: AzureImportOptions,
) -> Result<Policy, ImportError> {
    let original = value;
    let Some(original_object) = original.as_object() else {
        return Err(ImportError::NotAnObject);
    };

    let (document, base, wrappers) = match original.get("properties") {
        Some(JsonValue::Object(properties)) => (
            JsonValue::Object(properties.clone()),
            "/properties".to_string(),
            vec!["properties".to_string()],
        ),
        _ => (original.clone(), String::new(), Vec::new()),
    };
    let document_object = document
        .as_object()
        .ok_or_else(|| invalid(&base, "Azure document must be an object"))?;
    let fields = Fields::new(document_object, &base);

    let kind = original_object
        .get("type")
        .and_then(JsonValue::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    if kind.ends_with("/policydefinitions") || fields.get("policyrule").is_some() {
        return Err(invalid(
            &base,
            "Azure Policy definitions (policyRule) are not supported by this importer slice",
        ));
    }
    if kind.ends_with("/policyassignments") || fields.get("policydefinitionid").is_some() {
        return Err(invalid(
            &base,
            "Azure Policy assignments are not supported by this importer slice",
        ));
    }

    if kind.ends_with("/denyassignments")
        || (fields.get("principals").is_some() && fields.get("permissions").is_some())
    {
        parse_deny_assignment(original_object, &fields, &base, &wrappers, options)
    } else {
        parse_role(original_object, &fields, &base, &wrappers, options)
    }
}

/// Case-insensitive view over a JSON object that still knows original key
/// spelling and JSON Pointers.
struct Fields<'a> {
    object: &'a Map<String, JsonValue>,
    base: &'a str,
}

impl<'a> Fields<'a> {
    fn new(object: &'a Map<String, JsonValue>, base: &'a str) -> Self {
        Self { object, base }
    }

    fn get(&self, lower_key: &str) -> Option<(&'a str, &'a JsonValue, String)> {
        self.object.iter().find_map(|(key, value)| {
            if key.to_ascii_lowercase() == lower_key {
                Some((key.as_str(), value, join_pointer(self.base, key.as_str())))
            } else {
                None
            }
        })
    }

    fn string(&self, lower_key: &str) -> Option<String> {
        self.get(lower_key)
            .and_then(|(_, value, _)| value.as_str())
            .map(ToString::to_string)
    }
}

fn non_empty_pointer(pointer: &str) -> Option<String> {
    if pointer.is_empty() {
        None
    } else {
        Some(pointer.to_string())
    }
}

fn parse_role(
    original: &Map<String, JsonValue>,
    fields: &Fields<'_>,
    base: &str,
    wrappers: &[String],
    options: AzureImportOptions,
) -> Result<Policy, ImportError> {
    let (block_nodes, block_pointer) = parse_permission_blocks(fields, base)?;
    if block_nodes.is_empty() {
        return Err(invalid(
            base,
            "Azure role requires a nonempty permissions array or Actions/DataActions",
        ));
    }
    let permissions_expr = if block_nodes.len() == 1 {
        block_nodes.into_iter().next().expect("one block")
    } else {
        Node::or(block_nodes, non_empty_pointer(&block_pointer))
    };

    let mut parts = vec![permissions_expr];
    if let Some((_, value, pointer)) = fields.get("assignablescopes") {
        let scopes = string_list(value, &pointer, "assignableScopes")?;
        if !scopes.is_empty() {
            parts.push(Node::leaf(Leaf::scope(scopes), Some(pointer)));
        }
    }
    let body = combine_and(parts, non_empty_pointer(base)).finalize();

    let name = options
        .name
        .or_else(|| fields.string("rolename"))
        .or_else(|| fields.string("displayname"))
        .or_else(|| fields.string("name"))
        .or_else(|| {
            original
                .get("id")
                .and_then(JsonValue::as_str)
                .map(ToString::to_string)
        });
    let id = original
        .get("id")
        .and_then(JsonValue::as_str)
        .map(ToString::to_string)
        .or_else(|| fields.string("id"))
        .or_else(|| fields.string("name"));

    let source = SourceInfo {
        format: RBAC_FORMAT.to_string(),
        name: name.clone(),
        provider_detail: Some(RBAC_DETAIL.to_string()),
        version: None,
        id,
        wrappers: wrappers.to_vec(),
    };

    let rule = Rule {
        id: name,
        effect: RuleEffect::Permit,
        pointer: non_empty_pointer(base),
        status: body.status,
        body,
        diagnostics: Vec::new(),
    };
    Ok(Policy::new(
        Provider::Azure,
        source,
        Combiner::PermitOverrides,
        vec![rule],
    ))
}

fn parse_deny_assignment(
    original: &Map<String, JsonValue>,
    fields: &Fields<'_>,
    base: &str,
    wrappers: &[String],
    options: AzureImportOptions,
) -> Result<Policy, ImportError> {
    let (_, principals_value, principals_pointer) = fields
        .get("principals")
        .ok_or_else(|| invalid(base, "Azure deny assignment requires principals"))?;
    let principal_ids = principal_list(principals_value, &principals_pointer, "principals")?;
    let mut parts = vec![Node::leaf(
        Leaf::principal(PrincipalSet {
            any: false,
            entries: BTreeMap::from([("Principal".to_string(), principal_ids)]),
        }),
        Some(principals_pointer),
    )];

    if let Some((_, value, pointer)) = fields.get("excludeprincipals") {
        let excluded = principal_list(value, &pointer, "excludePrincipals")?;
        if !excluded.is_empty() {
            let leaf = Node::leaf(
                Leaf::principal(PrincipalSet {
                    any: false,
                    entries: BTreeMap::from([("Principal".to_string(), excluded)]),
                }),
                Some(pointer.clone()),
            );
            parts.push(Node::not(leaf, Some(pointer)));
        }
    }

    let (block_nodes, block_pointer) = parse_permission_blocks(fields, base)?;
    if block_nodes.is_empty() {
        return Err(invalid(
            base,
            "Azure deny assignment requires a nonempty permissions array",
        ));
    }
    let permission_expr = if block_nodes.len() == 1 {
        block_nodes.into_iter().next().expect("one block")
    } else {
        Node::or(block_nodes, non_empty_pointer(&block_pointer))
    };
    parts.push(permission_expr);

    if let Some((_, value, pointer)) = fields.get("scope") {
        let scope = value
            .as_str()
            .filter(|text| !text.is_empty())
            .ok_or_else(|| {
                invalid(
                    &pointer,
                    "Azure deny assignment scope must be nonempty text",
                )
            })?;
        parts.push(Node::leaf(
            Leaf::scope(vec![scope.to_string()]),
            Some(pointer),
        ));
    }

    let body = combine_and(parts, non_empty_pointer(base)).finalize();
    let name = options
        .name
        .or_else(|| fields.string("denyassignmentname"))
        .or_else(|| fields.string("name"))
        .or_else(|| {
            original
                .get("name")
                .and_then(JsonValue::as_str)
                .map(ToString::to_string)
        });
    let id = original
        .get("id")
        .and_then(JsonValue::as_str)
        .map(ToString::to_string)
        .or_else(|| fields.string("id"));

    let source = SourceInfo {
        format: DENY_ASSIGNMENT_FORMAT.to_string(),
        name,
        provider_detail: Some(DENY_ASSIGNMENT_DETAIL.to_string()),
        version: None,
        id,
        wrappers: wrappers.to_vec(),
    };
    let rule = Rule {
        id: None,
        effect: RuleEffect::Deny,
        pointer: non_empty_pointer(base),
        status: body.status,
        body,
        diagnostics: Vec::new(),
    };
    Ok(Policy::new(
        Provider::Azure,
        source,
        Combiner::DenyOverrides,
        vec![rule],
    ))
}

/// Collect the permission blocks of a role or deny assignment.
/// Returns `(nodes, pointer-of-permissions)`; `nodes` is empty when neither a
/// nonempty `permissions` array nor top-level `actions`/`dataActions` exist.
fn parse_permission_blocks(
    fields: &Fields<'_>,
    base: &str,
) -> Result<(Vec<Node>, String), ImportError> {
    if let Some((_, value, pointer)) = fields.get("permissions") {
        let blocks = value
            .as_array()
            .filter(|items| !items.is_empty())
            .ok_or_else(|| invalid(&pointer, "Azure permissions must be a nonempty array"))?;
        let mut nodes = Vec::with_capacity(blocks.len());
        for (index, block) in blocks.iter().enumerate() {
            let block_pointer = join_pointer(&pointer, &index.to_string());
            let object = block.as_object().ok_or_else(|| {
                invalid(&block_pointer, "each permissions entry must be an object")
            })?;
            let block_fields = Fields::new(object, &block_pointer);
            nodes.push(parse_permission_block(&block_fields, &block_pointer, true)?);
        }
        return Ok((nodes, pointer));
    }
    if fields.get("actions").is_some() || fields.get("dataactions").is_some() {
        return Ok((
            vec![parse_permission_block(fields, base, false)?],
            base.to_string(),
        ));
    }
    Ok((Vec::new(), base.to_string()))
}

fn parse_permission_block(
    fields: &Fields<'_>,
    block_pointer: &str,
    check_extra_fields: bool,
) -> Result<Node, ImportError> {
    let actions = permission_list(fields, "actions")?;
    let not_actions = permission_list(fields, "notactions")?;
    let data_actions = permission_list(fields, "dataactions")?;
    let not_data_actions = permission_list(fields, "notdataactions")?;

    let mut branches = Vec::new();
    let mut diagnostics = Vec::new();
    for (positive, negative, label) in [
        (actions, not_actions, "actions"),
        (data_actions, not_data_actions, "dataActions"),
    ] {
        let has_positive = positive
            .as_ref()
            .is_some_and(|(values, _)| !values.is_empty());
        if !has_positive {
            if let Some((negative_values, negative_pointer)) = &negative {
                if !negative_values.is_empty() {
                    diagnostics.push(Diagnostic::warning(
                        "negative_without_positive",
                        format!(
                            "Azure `{label}` has `not...` entries without a matching positive list; they have no effect"
                        ),
                        Some(negative_pointer.clone()),
                    ));
                }
            }
            continue;
        }
        let (values, pointer) = positive.expect("checked nonempty positive list");
        let mut clauses = vec![Node::leaf(Leaf::action(values), Some(pointer))];
        if let Some((negative_values, negative_pointer)) = negative {
            if !negative_values.is_empty() {
                let leaf = Node::leaf(
                    Leaf::action(negative_values),
                    Some(negative_pointer.clone()),
                );
                clauses.push(Node::not(leaf, Some(negative_pointer)));
            }
        }
        branches.push(combine_and(clauses, None));
    }

    let permission_expr = if branches.is_empty() {
        // Empty union = false (author's empty-OR convention).
        Node::or(Vec::new(), non_empty_pointer(block_pointer))
    } else if branches.len() == 1 {
        branches.pop().expect("one branch")
    } else {
        Node::or(branches, non_empty_pointer(block_pointer))
    };

    let mut block_parts = vec![permission_expr];

    if let Some((_, value, pointer)) = fields.get("condition") {
        let expression = value
            .as_str()
            .filter(|text| !text.is_empty())
            .ok_or_else(|| invalid(&pointer, "Azure permission condition must be nonempty text"))?;
        let version = fields
            .get("conditionversion")
            .and_then(|(_, value, _)| value.as_str());
        let condition = ConditionLeaf {
            operator: "AzureABAC".to_string(),
            base_operator: ConditionOperator::Opaque,
            modifier: ConditionModifier::None,
            key: "condition".to_string(),
            values: vec![JsonValue::String(expression.to_string())],
            condition_raw: Some(expression.to_string()),
            condition_raw_type: Some("azure_abac".to_string()),
            condition_json: Some(json!({
                "condition": expression,
                "conditionVersion": version,
            })),
            condition_cel: None,
        };
        let mut node = Node::leaf(Leaf::condition(condition), Some(pointer.clone()));
        node.status = ImportStatus::Opaque;
        node.diagnostics.push(
            Diagnostic::warning(
                "azure_abac_condition",
                "Azure ABAC permission condition is preserved raw and marked opaque",
                Some(pointer),
            )
            .with_fidelity(Fidelity::Unsupported),
        );
        block_parts.push(node);
    }

    if check_extra_fields {
        for key in fields.object.keys() {
            let lower = key.to_ascii_lowercase();
            if !matches!(
                lower.as_str(),
                "actions"
                    | "notactions"
                    | "dataactions"
                    | "notdataactions"
                    | "condition"
                    | "conditionversion"
            ) {
                diagnostics.push(Diagnostic::warning(
                    "unparsed_permission_field",
                    format!("permission field `{key}` is not modelled by the Azure importer"),
                    Some(join_pointer(block_pointer, key)),
                ));
            }
        }
    }

    let mut node = combine_and(block_parts, non_empty_pointer(block_pointer)).finalize();
    if !diagnostics.is_empty() {
        // Diagnostics that carry no fidelity are warnings that make the node
        // partial; opaque children already dragged the status to opaque.
        let diagnostic_status = diagnostics
            .iter()
            .map(|diagnostic| {
                if diagnostic.fidelity == Some(Fidelity::Unsupported) {
                    ImportStatus::Opaque
                } else {
                    ImportStatus::Partial
                }
            })
            .fold(node.status, ImportStatus::worst);
        node.status = diagnostic_status;
        node.diagnostics.extend(diagnostics);
    }
    Ok(node)
}

fn permission_list(
    fields: &Fields<'_>,
    lower_key: &str,
) -> Result<Option<(Vec<String>, String)>, ImportError> {
    let Some((_, value, pointer)) = fields.get(lower_key) else {
        return Ok(None);
    };
    let values = string_list(value, &pointer, lower_key)?;
    Ok(Some((values, pointer)))
}

fn principal_list(
    value: &JsonValue,
    pointer: &str,
    field: &str,
) -> Result<Vec<String>, ImportError> {
    let items = value
        .as_array()
        .ok_or_else(|| invalid(pointer, format!("Azure {field} must be an array")))?;
    let mut ids = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let item_pointer = join_pointer(pointer, &index.to_string());
        let object = item.as_object().ok_or_else(|| {
            invalid(
                &item_pointer,
                format!("each {field} entry must be an object"),
            )
        })?;
        let id = object
            .get("id")
            .and_then(JsonValue::as_str)
            .filter(|text| !text.is_empty())
            .ok_or_else(|| {
                invalid(
                    &item_pointer,
                    format!("{field} entries require a nonempty id"),
                )
            })?;
        ids.push(id.to_string());
    }
    Ok(ids)
}

fn string_list(value: &JsonValue, pointer: &str, field: &str) -> Result<Vec<String>, ImportError> {
    let items = value.as_array().ok_or_else(|| {
        invalid(
            pointer,
            format!("Azure {field} must be an array of nonempty strings"),
        )
    })?;
    items
        .iter()
        .enumerate()
        .map(|(index, item)| match item {
            JsonValue::String(text) if !text.is_empty() => Ok(text.clone()),
            _ => Err(invalid(
                &join_pointer(pointer, &index.to_string()),
                format!("Azure {field} entries must be nonempty strings"),
            )),
        })
        .collect()
}

fn combine_and(mut parts: Vec<Node>, pointer: Option<String>) -> Node {
    if parts.len() == 1 {
        parts.pop().expect("one part")
    } else {
        Node::and(parts, pointer)
    }
}
