//! AWS IAM policy JSON importer.
//!
//! The importer translates AWS `Statement` documents into the neutral PAP IR:
//!
//! * the policy keeps the AWS combiner (`DenyOverrides`) and each statement
//!   becomes a [`Rule`] with its own [`RuleEffect`];
//! * each statement body is an `AND` of dimension-tagged leaves (`action`,
//!   `resource`, optional `principal`, one `condition` leaf per
//!   `(operator, key)` pair);
//! * `NotAction` / `NotResource` / `NotPrincipal` become `NOT(leaf)` nodes;
//! * every node carries a JSON Pointer back into the source document and an
//!   [`ImportStatus`] (unknown condition operators stay as `opaque` leaves).

use std::collections::BTreeMap;

use pap_ir::{
    join_pointer, Combiner, ConditionLeaf, ConditionModifier, ConditionOperator, Diagnostic,
    Fidelity, ImportStatus, Leaf, Node, Policy, PrincipalSet, Provider, Rule, RuleEffect,
    SourceInfo, IR_VERSION,
};
use serde_json::{Map, Value as JsonValue};

use crate::error::{invalid, ImportError};
use crate::json::parse_json_unique;

/// Format identifier recorded in [`SourceInfo::format`].
pub const FORMAT: &str = "aws_iam_policy";

/// Options for [`parse_policy_with`] / [`parse_policy_value`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwsImportOptions {
    /// Overrides the document name derived from `PolicyName` / `Arn` / `Id`.
    pub name: Option<String>,
    /// Provider detail stored in the IR (`arn:aws` by default, matching the
    /// existing Python parser).
    pub provider_detail: String,
}

impl Default for AwsImportOptions {
    fn default() -> Self {
        Self {
            name: None,
            provider_detail: "arn:aws".to_string(),
        }
    }
}

/// Parse an AWS IAM policy document with default options.
pub fn parse_policy(source: &str) -> Result<Policy, ImportError> {
    parse_policy_with(source, AwsImportOptions::default())
}

/// Parse an AWS IAM policy document as JSON text.
pub fn parse_policy_with(source: &str, options: AwsImportOptions) -> Result<Policy, ImportError> {
    let value = parse_json_unique(source)?;
    parse_policy_value(&value, options)
}

/// Parse an already-decoded AWS IAM policy JSON value.
pub fn parse_policy_value(
    value: &JsonValue,
    options: AwsImportOptions,
) -> Result<Policy, ImportError> {
    let original = value.clone();
    if !original.is_object() {
        return Err(ImportError::NotAnObject);
    }

    let (document, document_pointer, wrappers) = unwrap_document(&original)?;
    let statements = statements_of(&document, &document_pointer)?;

    let source = SourceInfo {
        format: FORMAT.to_string(),
        name: options
            .name
            .clone()
            .or_else(|| string_field(&original, "PolicyName"))
            .or_else(|| string_field(&original, "Arn"))
            .or_else(|| string_field(&document, "Id")),
        provider_detail: Some(options.provider_detail.clone()),
        version: string_field(&document, "Version"),
        id: string_field(&original, "Arn").or_else(|| string_field(&document, "Id")),
        wrappers: wrappers.clone(),
    };

    let mut rules = Vec::with_capacity(statements.len());
    for (statement, statement_pointer) in &statements {
        rules.push(parse_statement(statement, statement_pointer)?);
    }

    let policy = Policy::new(Provider::Aws, source, Combiner::DenyOverrides, rules);
    debug_assert_eq!(policy.ir_version, IR_VERSION);
    Ok(policy)
}

/// Traverse AWS wrappers (`PolicyVersion`, `Document`, `PolicyDocument`).
/// Returns the policy document, the JSON pointer prefix it lives under, and
/// the wrapper keys traversed outermost-first.
fn unwrap_document(original: &JsonValue) -> Result<(JsonValue, String, Vec<String>), ImportError> {
    let mut document = original.clone();
    let mut base = String::new();
    let mut wrappers = Vec::new();

    loop {
        if document.get("Statement").is_some() {
            break;
        }
        let Some(object) = document.as_object() else {
            return Err(invalid(
                &base,
                "wrapped policy document must be a JSON object",
            ));
        };
        let mut advanced = false;
        for key in ["PolicyVersion", "Document", "PolicyDocument"] {
            let Some(raw) = object.get(key) else {
                continue;
            };
            let key_pointer = join_pointer(&base, key);
            let next = match raw {
                JsonValue::String(text) => parse_json_unique(text).map_err(|error| {
                    invalid(&key_pointer, format!("invalid embedded JSON: {error}"))
                })?,
                JsonValue::Object(_) => raw.clone(),
                _ => {
                    return Err(invalid(
                        &key_pointer,
                        format!("{key} must be a JSON object or a JSON-encoded string"),
                    ))
                }
            };
            if !next.is_object() {
                return Err(invalid(
                    &key_pointer,
                    format!("{key} must decode to a JSON object"),
                ));
            }
            base = key_pointer;
            wrappers.push(key.to_string());
            document = next;
            advanced = true;
            break;
        }
        if !advanced {
            break;
        }
    }

    Ok((document, base, wrappers))
}

fn statements_of<'a>(
    document: &'a JsonValue,
    base: &str,
) -> Result<Vec<(&'a JsonValue, String)>, ImportError> {
    let statement_pointer = join_pointer(base, "Statement");
    match document.get("Statement") {
        Some(JsonValue::Array(items)) if !items.is_empty() => Ok(items
            .iter()
            .enumerate()
            .map(|(index, item)| (item, join_pointer(&statement_pointer, &index.to_string())))
            .collect()),
        Some(JsonValue::Object(_)) => Ok(vec![(
            document.get("Statement").expect("checked above"),
            statement_pointer,
        )]),
        Some(_) => Err(invalid(
            &statement_pointer,
            "AWS policy requires a nonempty Statement object or array",
        )),
        None => Err(invalid(
            &statement_pointer,
            "AWS policy requires a nonempty Statement object or array",
        )),
    }
}

fn parse_statement(statement: &JsonValue, statement_pointer: &str) -> Result<Rule, ImportError> {
    let Some(object) = statement.as_object() else {
        return Err(invalid(statement_pointer, "statement must be an object"));
    };

    let effect_pointer = join_pointer(statement_pointer, "Effect");
    let effect = match object.get("Effect") {
        Some(JsonValue::String(value)) if value == "Allow" => RuleEffect::Permit,
        Some(JsonValue::String(value)) if value == "Deny" => RuleEffect::Deny,
        Some(_) => {
            return Err(invalid(
                &effect_pointer,
                "Effect must be \"Allow\" or \"Deny\"",
            ))
        }
        None => return Err(invalid(&effect_pointer, "statement requires Effect")),
    };

    let sid = match object.get("Sid") {
        Some(JsonValue::String(value)) => Some(value.clone()),
        Some(_) => {
            return Err(invalid(
                &join_pointer(statement_pointer, "Sid"),
                "Sid must be text",
            ))
        }
        None => None,
    };

    let mut nodes: Vec<Node> = Vec::new();

    // Action / NotAction (exactly one is required).
    let action_key = exclusive_key(
        object,
        "Action",
        "NotAction",
        statement_pointer,
        true,
        "requires exactly one of Action or NotAction",
    )?
    .ok_or_else(|| {
        invalid(
            statement_pointer,
            "statement requires exactly one of Action or NotAction",
        )
    })?;
    let action_pointer = join_pointer(statement_pointer, action_key);
    let action_values = string_values(object.get(action_key), &action_pointer, action_key)?;
    let action_leaf = Node::leaf(Leaf::action(action_values), Some(action_pointer.clone()));
    nodes.push(if action_key == "NotAction" {
        Node::not(action_leaf, Some(action_pointer))
    } else {
        action_leaf
    });

    // Resource / NotResource (optional only for trust policies).
    let resource_key = exclusive_key(
        object,
        "Resource",
        "NotResource",
        statement_pointer,
        false,
        "Resource and NotResource cannot both be present",
    )?;
    if let Some(key) = resource_key {
        let key_pointer = join_pointer(statement_pointer, key);
        let values = string_values(object.get(key), &key_pointer, key)?;
        let leaf = Node::leaf(Leaf::resource(values), Some(key_pointer.clone()));
        nodes.push(if key == "NotResource" {
            Node::not(leaf, Some(key_pointer))
        } else {
            leaf
        });
    }

    // Principal / NotPrincipal (trust and resource policies).
    let principal_key = exclusive_key(
        object,
        "Principal",
        "NotPrincipal",
        statement_pointer,
        false,
        "Principal and NotPrincipal cannot both be present",
    )?;
    if let Some(key) = principal_key {
        let key_pointer = join_pointer(statement_pointer, key);
        let principals = parse_principal(object.get(key), &key_pointer)?;
        let leaf = Node::leaf(Leaf::principal(principals), Some(key_pointer.clone()));
        nodes.push(if key == "NotPrincipal" {
            Node::not(leaf, Some(key_pointer))
        } else {
            leaf
        });
    }

    // AWS trust policies describe a role implicitly and may omit Resource.
    if resource_key.is_none() && principal_key.is_none() {
        return Err(invalid(
            statement_pointer,
            "statement requires a resource or trust-policy principal",
        ));
    }

    // Condition leaves.
    if let Some(condition) = object.get("Condition") {
        let condition_pointer = join_pointer(statement_pointer, "Condition");
        nodes.extend(parse_condition(condition, &condition_pointer)?);
    }

    let body = (if nodes.len() == 1 {
        nodes.pop().expect("length checked")
    } else {
        Node::and(nodes, Some(statement_pointer.to_string()))
    })
    .finalize();

    // Warn about statement fields we did not model instead of dropping them
    // silently.
    let known = [
        "Effect",
        "Sid",
        "Action",
        "NotAction",
        "Resource",
        "NotResource",
        "Principal",
        "NotPrincipal",
        "Condition",
    ];
    let mut diagnostics = Vec::new();
    for key in object.keys() {
        if !known.contains(&key.as_str()) {
            diagnostics.push(Diagnostic::warning(
                "unparsed_statement_field",
                format!("statement field `{key}` is not modelled by the AWS importer"),
                Some(join_pointer(statement_pointer, key)),
            ));
        }
    }

    let mut status = body.status;
    if !diagnostics.is_empty() {
        status = status.worst(ImportStatus::Partial);
    }

    Ok(Rule {
        id: sid,
        effect,
        pointer: Some(statement_pointer.to_string()),
        status,
        body,
        diagnostics,
    })
}

/// Check mutually exclusive statement fields and return the present key.
fn exclusive_key<'a>(
    object: &'a Map<String, JsonValue>,
    positive: &'a str,
    negative: &'a str,
    statement_pointer: &str,
    required: bool,
    message: &str,
) -> Result<Option<&'a str>, ImportError> {
    let present_positive = object.contains_key(positive);
    let present_negative = object.contains_key(negative);
    if present_positive && present_negative {
        return Err(invalid(
            statement_pointer,
            format!("{positive} and {negative} cannot both be present"),
        ));
    }
    if present_positive {
        return Ok(Some(positive));
    }
    if present_negative {
        return Ok(Some(negative));
    }
    if required {
        return Err(invalid(statement_pointer, message));
    }
    Ok(None)
}

fn string_values(
    value: Option<&JsonValue>,
    pointer: &str,
    field: &str,
) -> Result<Vec<String>, ImportError> {
    let Some(value) = value else {
        return Err(invalid(pointer, format!("missing {field}")));
    };
    match value {
        JsonValue::String(item) if !item.is_empty() => Ok(vec![item.clone()]),
        JsonValue::Array(items) if !items.is_empty() => items
            .iter()
            .enumerate()
            .map(|(index, item)| match item {
                JsonValue::String(text) if !text.is_empty() => Ok(text.clone()),
                _ => Err(invalid(
                    &join_pointer(pointer, &index.to_string()),
                    format!("{field} entries must be nonempty strings"),
                )),
            })
            .collect(),
        _ => Err(invalid(
            pointer,
            format!("{field} must be a nonempty string or array of nonempty strings"),
        )),
    }
}

fn parse_principal(value: Option<&JsonValue>, pointer: &str) -> Result<PrincipalSet, ImportError> {
    match value {
        Some(JsonValue::String(symbol)) if symbol == "*" => Ok(PrincipalSet::any()),
        Some(JsonValue::Object(entries)) if !entries.is_empty() => {
            let mut parsed = BTreeMap::new();
            for (kind, raw) in entries {
                let kind_pointer = join_pointer(pointer, kind);
                let values = string_values(Some(raw), &kind_pointer, &format!("Principal.{kind}"))?;
                parsed.insert(kind.clone(), values);
            }
            Ok(PrincipalSet {
                any: false,
                entries: parsed,
            })
        }
        Some(_) => Err(invalid(
            pointer,
            "Principal must be \"*\" or a nonempty map of principal types to strings",
        )),
        None => Err(invalid(pointer, "missing principal")),
    }
}

fn parse_condition(
    condition: &JsonValue,
    condition_pointer: &str,
) -> Result<Vec<Node>, ImportError> {
    let Some(operators) = condition.as_object() else {
        return Err(invalid(condition_pointer, "Condition must be an object"));
    };
    let mut leaves = Vec::new();
    for (operator, key_map) in operators {
        let operator_pointer = join_pointer(condition_pointer, operator);
        let Some(keys) = key_map.as_object() else {
            return Err(invalid(
                &operator_pointer,
                format!("condition operator `{operator}` must map keys to values"),
            ));
        };
        for (key, raw_value) in keys {
            let key_pointer = join_pointer(&operator_pointer, key);
            let values = condition_values(raw_value, &key_pointer)?;
            let (base_operator, modifier) = parse_condition_operator(operator);
            let fragment = condition_fragment(operator, key, raw_value);
            let condition = ConditionLeaf {
                operator: operator.clone(),
                base_operator,
                modifier,
                key: key.clone(),
                values,
                condition_raw: Some(
                    serde_json::to_string(&fragment).expect("JSON map serialization cannot fail"),
                ),
                condition_raw_type: Some("json".to_string()),
                condition_json: Some(fragment),
                condition_cel: None,
            };
            let status = condition.support_status();
            let mut node = Node::leaf(Leaf::condition(condition), Some(key_pointer.clone()));
            node.status = status;
            if status == ImportStatus::Opaque {
                node.diagnostics.push(
                    Diagnostic::warning(
                        "unsupported_condition_operator",
                        format!(
                            "unsupported AWS condition operator `{operator}`; kept as an opaque leaf"
                        ),
                        Some(key_pointer),
                    )
                    .with_fidelity(Fidelity::Unsupported),
                );
            } else if status == ImportStatus::Partial {
                let (reason, fidelity) = if modifier != ConditionModifier::None {
                    (
                        format!("condition modifier on `{operator}` changes missing-key or multi-value semantics"),
                        Fidelity::Unknown,
                    )
                } else {
                    (
                        format!("condition operator `{operator}` uses wildcard matching"),
                        Fidelity::Unknown,
                    )
                };
                node.diagnostics.push(
                    Diagnostic::warning("condition_requires_review", reason, Some(key_pointer))
                        .with_fidelity(fidelity),
                );
            }
            leaves.push(node);
        }
    }
    Ok(leaves)
}

/// Build the single-entry condition fragment `{operator: {key: raw_value}}`
/// preserved in `condition_raw` / `condition_json`.
fn condition_fragment(operator: &str, key: &str, raw_value: &JsonValue) -> JsonValue {
    let mut values = Map::new();
    values.insert(key.to_string(), raw_value.clone());
    let mut operator_entry = Map::new();
    operator_entry.insert(operator.to_string(), JsonValue::Object(values));
    JsonValue::Object(operator_entry)
}

fn condition_values(value: &JsonValue, pointer: &str) -> Result<Vec<JsonValue>, ImportError> {
    let is_scalar = |candidate: &JsonValue| {
        matches!(
            candidate,
            JsonValue::String(_) | JsonValue::Number(_) | JsonValue::Bool(_)
        )
    };
    match value {
        candidate if is_scalar(candidate) => Ok(vec![candidate.clone()]),
        JsonValue::Array(items) if !items.is_empty() => items
            .iter()
            .enumerate()
            .map(|(index, item)| {
                if is_scalar(item) {
                    Ok(item.clone())
                } else {
                    Err(invalid(
                        &join_pointer(pointer, &index.to_string()),
                        "condition values must be strings, numbers, or booleans",
                    ))
                }
            })
            .collect(),
        _ => Err(invalid(
            pointer,
            "condition value must be a string, number, boolean, or nonempty array of them",
        )),
    }
}

/// Split an AWS condition operator into its base operator and set/`IfExists`
/// modifier. Unknown operators keep the original spelling in the leaf and map
/// to [`ConditionOperator::Opaque`].
fn parse_condition_operator(raw: &str) -> (ConditionOperator, ConditionModifier) {
    let mut body = raw;
    let mut modifier = ConditionModifier::None;
    if let Some(rest) = body.strip_prefix("ForAllValues:") {
        modifier = ConditionModifier::ForAllValues;
        body = rest;
    } else if let Some(rest) = body.strip_prefix("ForAnyValue:") {
        modifier = ConditionModifier::ForAnyValue;
        body = rest;
    }
    if let Some(rest) = body.strip_suffix("IfExists") {
        body = rest;
        modifier = match modifier {
            ConditionModifier::None => ConditionModifier::IfExists,
            ConditionModifier::ForAllValues => ConditionModifier::ForAllValuesIfExists,
            ConditionModifier::ForAnyValue => ConditionModifier::ForAnyValueIfExists,
            existing => existing,
        };
    }

    let base = match body {
        "StringEquals" => ConditionOperator::StringEquals,
        "StringNotEquals" => ConditionOperator::StringNotEquals,
        "StringEqualsIgnoreCase" => ConditionOperator::StringEqualsIgnoreCase,
        "StringNotEqualsIgnoreCase" => ConditionOperator::StringNotEqualsIgnoreCase,
        "StringLike" => ConditionOperator::StringLike,
        "StringNotLike" => ConditionOperator::StringNotLike,
        "NumericEquals" => ConditionOperator::NumericEquals,
        "NumericNotEquals" => ConditionOperator::NumericNotEquals,
        "NumericLessThan" => ConditionOperator::NumericLessThan,
        "NumericLessThanEquals" => ConditionOperator::NumericLessThanEquals,
        "NumericGreaterThan" => ConditionOperator::NumericGreaterThan,
        "NumericGreaterThanEquals" => ConditionOperator::NumericGreaterThanEquals,
        "DateEquals" => ConditionOperator::DateEquals,
        "DateNotEquals" => ConditionOperator::DateNotEquals,
        "DateLessThan" => ConditionOperator::DateLessThan,
        "DateLessThanEquals" => ConditionOperator::DateLessThanEquals,
        "DateGreaterThan" => ConditionOperator::DateGreaterThan,
        "DateGreaterThanEquals" => ConditionOperator::DateGreaterThanEquals,
        "Bool" => ConditionOperator::Bool,
        "BinaryEquals" => ConditionOperator::BinaryEquals,
        "IpAddress" => ConditionOperator::IpAddress,
        "NotIpAddress" => ConditionOperator::NotIpAddress,
        "ArnEquals" => ConditionOperator::ArnEquals,
        "ArnLike" => ConditionOperator::ArnLike,
        "ArnNotEquals" => ConditionOperator::ArnNotEquals,
        "ArnNotLike" => ConditionOperator::ArnNotLike,
        "Null" => ConditionOperator::Null,
        _ => ConditionOperator::Opaque,
    };
    (base, modifier)
}

fn string_field(value: &JsonValue, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(JsonValue::as_str)
        .map(ToString::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn condition_operator_variants_parse() {
        assert_eq!(
            parse_condition_operator("StringEquals"),
            (ConditionOperator::StringEquals, ConditionModifier::None)
        );
        assert_eq!(
            parse_condition_operator("ForAllValues:StringEquals"),
            (
                ConditionOperator::StringEquals,
                ConditionModifier::ForAllValues
            )
        );
        assert_eq!(
            parse_condition_operator("ForAllValues:StringEqualsIfExists"),
            (
                ConditionOperator::StringEquals,
                ConditionModifier::ForAllValuesIfExists
            )
        );
        assert_eq!(
            parse_condition_operator("StringNotEqualsIfExists"),
            (
                ConditionOperator::StringNotEquals,
                ConditionModifier::IfExists
            )
        );
        assert_eq!(
            parse_condition_operator("MadeUpOperator"),
            (ConditionOperator::Opaque, ConditionModifier::None)
        );
    }
}
