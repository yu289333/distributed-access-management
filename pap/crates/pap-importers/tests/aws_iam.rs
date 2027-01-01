use std::path::PathBuf;

use pap_importers::aws_iam::{parse_policy, parse_policy_with, AwsImportOptions};
use pap_importers::ImportError;
use pap_ir::{
    Combiner, ConditionModifier, ConditionOperator, Fidelity, ImportStatus, Leaf, Node, NodeKind,
    Provider, RuleEffect,
};

fn example(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../examples")
        .join(name);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn condition(node: &Node) -> Option<&pap_ir::ConditionLeaf> {
    match &node.kind {
        NodeKind::Leaf(Leaf::Condition(condition)) => Some(condition),
        _ => None,
    }
}

fn children(node: &Node) -> &[Node] {
    match &node.kind {
        NodeKind::And { children } | NodeKind::Or { children } => children,
        _ => &[],
    }
}

#[test]
fn every_aws_example_in_the_repository_imports_and_round_trips() {
    let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../examples");
    let mut count = 0;
    for entry in std::fs::read_dir(&directory).expect("examples directory") {
        let path = entry.unwrap().path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if !name.starts_with("aws-") || !name.ends_with(".json") {
            continue;
        }
        count += 1;
        let source = std::fs::read_to_string(&path).unwrap();
        let policy = parse_policy(&source).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(policy.provider, Provider::Aws, "{name}");
        assert_eq!(policy.combiner, Combiner::DenyOverrides, "{name}");
        assert_eq!(policy.ir_version, pap_ir::IR_VERSION, "{name}");
        assert!(!policy.rules.is_empty(), "{name}");
        let json = serde_json::to_string(&policy).expect("serialize IR");
        let decoded: pap_ir::Policy = serde_json::from_str(&json).expect("deserialize IR");
        assert_eq!(decoded, policy, "{name}");
    }
    assert_eq!(count, 12, "expected the 12 AWS examples in examples/");
}

#[test]
fn ec2_readonly_has_one_and_body_per_statement_with_action_leaves() {
    let policy = parse_policy(&example("aws-ec2-readonly.json")).unwrap();
    assert_eq!(policy.rules.len(), 4);
    assert_eq!(policy.status, ImportStatus::Supported);
    assert_eq!(policy.source.version.as_deref(), Some("2012-10-17"));

    let first = &policy.rules[0];
    assert_eq!(first.effect, RuleEffect::Permit);
    assert_eq!(first.pointer.as_deref(), Some("/Statement/0"));
    let body = children(&first.body);
    assert_eq!(body.len(), 2, "action + resource");
    let NodeKind::Leaf(Leaf::Action { values }) = &body[0].kind else {
        panic!("first child should be an action leaf");
    };
    assert_eq!(values, &vec!["ec2:Describe*".to_string()]);
    assert_eq!(body[0].pointer.as_deref(), Some("/Statement/0/Action"));
    let NodeKind::Leaf(Leaf::Resource { values }) = &body[1].kind else {
        panic!("second child should be a resource leaf");
    };
    assert_eq!(values, &vec!["*".to_string()]);
    assert_eq!(body[1].pointer.as_deref(), Some("/Statement/0/Resource"));

    let third = children(&policy.rules[2].body);
    let NodeKind::Leaf(Leaf::Action { values }) = &third[0].kind else {
        panic!("action leaf expected");
    };
    assert_eq!(values.len(), 3);
}

#[test]
fn condition_operators_keep_raw_json_pointer_and_status() {
    let policy = parse_policy(&example("aws-create-user-with-tags.json")).unwrap();
    assert_eq!(policy.rules.len(), 1);
    let rule = &policy.rules[0];
    assert_eq!(rule.id.as_deref(), Some("TagUsersWithOnlyTheseTags"));
    assert_eq!(rule.status, ImportStatus::Partial);
    assert_eq!(policy.status, ImportStatus::Partial);

    let body = children(&rule.body);
    // action + resource + 3 condition entries
    assert_eq!(body.len(), 5);
    let conditions: Vec<_> = body.iter().filter_map(condition).collect();
    assert_eq!(conditions.len(), 3);

    let department = conditions
        .iter()
        .find(|item| item.key == "aws:RequestTag/Department")
        .expect("department condition");
    assert_eq!(department.operator, "StringEqualsIfExists");
    assert_eq!(department.base_operator, ConditionOperator::StringEquals);
    assert_eq!(department.modifier, ConditionModifier::IfExists);
    assert_eq!(department.values.len(), 2);
    assert_eq!(
        department.values[0],
        serde_json::Value::String("Development".into())
    );
    assert_eq!(department.condition_raw_type.as_deref(), Some("json"));
    assert_eq!(
        department.condition_json,
        Some(serde_json::json!({
            "StringEqualsIfExists": {
                "aws:RequestTag/Department": ["Development", "QualityAssurance"]
            }
        }))
    );
    assert!(department
        .condition_raw
        .as_deref()
        .unwrap()
        .contains("StringEqualsIfExists"));
    assert_eq!(department.condition_cel, None);

    let department_node = body
        .iter()
        .find(|node| condition(node).map(|c| c.key.as_str()) == Some("aws:RequestTag/Department"))
        .unwrap();
    assert_eq!(
        department_node.pointer.as_deref(),
        Some("/Statement/0/Condition/StringEqualsIfExists/aws:RequestTag~1Department")
    );
    assert_eq!(department_node.status, ImportStatus::Partial);
    assert_eq!(department_node.diagnostics.len(), 1);
    assert_eq!(
        department_node.diagnostics[0].code,
        "condition_requires_review"
    );

    let tag_keys = conditions
        .iter()
        .find(|item| item.key == "aws:TagKeys")
        .expect("tag keys condition");
    assert_eq!(tag_keys.operator, "ForAllValues:StringEquals");
    assert_eq!(tag_keys.base_operator, ConditionOperator::StringEquals);
    assert_eq!(tag_keys.modifier, ConditionModifier::ForAllValues);
    assert_eq!(tag_keys.support_status(), ImportStatus::Partial);
}

#[test]
fn not_action_and_not_resource_become_not_nodes() {
    let policy = parse_policy(&example("aws-s3-deny-except-bucket.json")).unwrap();
    assert_eq!(policy.rules.len(), 2);
    assert_eq!(policy.rules[0].effect, RuleEffect::Permit);
    assert_eq!(policy.rules[1].effect, RuleEffect::Deny);

    let deny_children = children(&policy.rules[1].body);
    assert_eq!(deny_children.len(), 2);
    for child in deny_children {
        assert!(matches!(child.kind, NodeKind::Not { .. }));
    }
    let NodeKind::Not { child: action } = &deny_children[0].kind else {
        unreachable!()
    };
    assert_eq!(action.pointer.as_deref(), Some("/Statement/1/NotAction"));
    assert!(matches!(
        &action.kind,
        NodeKind::Leaf(Leaf::Action { values }) if values == &vec!["s3:*".to_string()]
    ));
    let NodeKind::Not { child: resource } = &deny_children[1].kind else {
        unreachable!()
    };
    assert_eq!(
        resource.pointer.as_deref(),
        Some("/Statement/1/NotResource")
    );
    assert_eq!(policy.rules[1].status, ImportStatus::Supported);
}

#[test]
fn single_object_statement_is_supported() {
    let policy = parse_policy(&example("aws-deny-outside-ip-ranges.json")).unwrap();
    assert_eq!(policy.rules.len(), 1);
    let rule = &policy.rules[0];
    assert_eq!(rule.effect, RuleEffect::Deny);
    assert_eq!(rule.pointer.as_deref(), Some("/Statement"));
    let conditions: Vec<_> = children(&rule.body).iter().filter_map(condition).collect();
    assert_eq!(conditions.len(), 2);

    let ip = conditions
        .iter()
        .find(|item| item.key == "aws:SourceIp")
        .expect("source ip condition");
    assert_eq!(ip.operator, "NotIpAddress");
    assert_eq!(ip.base_operator, ConditionOperator::NotIpAddress);
    assert_eq!(ip.values.len(), 2);
    assert!(ip
        .condition_json
        .as_ref()
        .unwrap()
        .get("NotIpAddress")
        .is_some());

    let flag = conditions
        .iter()
        .find(|item| item.key == "aws:ViaAWSService")
        .expect("bool condition");
    assert_eq!(flag.base_operator, ConditionOperator::Bool);
    assert_eq!(flag.values, vec![serde_json::Value::String("false".into())]);
    assert_eq!(rule.status, ImportStatus::Supported);
}

#[test]
fn wrappers_are_traversed_and_recorded() {
    let policy = parse_policy(&example("aws-ec2-full-access-api.json")).unwrap();
    assert_eq!(policy.source.wrappers, vec!["Document".to_string()]);
    assert_eq!(
        policy.source.id.as_deref(),
        Some("arn:aws:iam::aws:policy/AmazonEC2FullAccess")
    );
    assert_eq!(
        policy.rules[0].body.pointer.as_deref(),
        Some("/Document/Statement/0")
    );
    let body = children(&policy.rules[0].body);
    assert_eq!(
        body[0].pointer.as_deref(),
        Some("/Document/Statement/0/Action")
    );

    let nested = parse_policy(
        r#"{
            "PolicyVersion": {
                "VersionId": "v1",
                "Document": {
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": "*"
                    }
                }
            }
        }"#,
    )
    .unwrap();
    assert_eq!(
        nested.source.wrappers,
        vec!["PolicyVersion".to_string(), "Document".to_string()]
    );
    assert_eq!(
        nested.rules[0].pointer.as_deref(),
        Some("/PolicyVersion/Document/Statement")
    );
    assert_eq!(
        children(&nested.rules[0].body)[0].pointer.as_deref(),
        Some("/PolicyVersion/Document/Statement/Action")
    );

    let encoded = parse_policy(
        r#"{
            "PolicyName": "Encoded",
            "PolicyDocument": "{\"Statement\":{\"Effect\":\"Deny\",\"Action\":\"*\",\"Resource\":\"*\"}}"
        }"#,
    )
    .unwrap();
    assert_eq!(encoded.source.wrappers, vec!["PolicyDocument".to_string()]);
    assert_eq!(encoded.source.name.as_deref(), Some("Encoded"));
    assert_eq!(encoded.rules[0].effect, RuleEffect::Deny);
    assert_eq!(
        encoded.rules[0].pointer.as_deref(),
        Some("/PolicyDocument/Statement")
    );
}

#[test]
fn trust_policy_principal_is_parsed_without_a_resource() {
    let policy = parse_policy(&example("aws-ec2-trust-policy.json")).unwrap();
    assert_eq!(policy.rules.len(), 1);
    let body = children(&policy.rules[0].body);
    assert_eq!(body.len(), 2, "action + principal");
    let principal = body
        .iter()
        .find_map(|node| match &node.kind {
            NodeKind::Leaf(Leaf::Principal { principals }) => Some(principals),
            _ => None,
        })
        .expect("principal leaf");
    assert!(!principal.any);
    assert_eq!(
        principal.entries.get("Service").unwrap(),
        &vec!["ec2.amazonaws.com".to_string()]
    );
    assert_eq!(policy.rules[0].status, ImportStatus::Supported);
}

#[test]
fn mixed_allow_and_deny_rules_stay_in_source_order() {
    let policy = parse_policy(&example("aws-mfa-mandated-policy.json")).unwrap();
    assert_eq!(policy.rules.len(), 6);
    assert_eq!(
        policy
            .rules
            .iter()
            .map(|rule| rule.effect)
            .collect::<Vec<_>>(),
        vec![
            RuleEffect::Permit,
            RuleEffect::Permit,
            RuleEffect::Permit,
            RuleEffect::Permit,
            RuleEffect::Permit,
            RuleEffect::Deny,
        ]
    );
    assert!(policy
        .rules
        .iter()
        .all(|rule| rule.id.as_deref().is_some_and(|id| !id.is_empty())));
    // The last Deny statement uses `NotAction` and `BoolIfExists`; the latter
    // is marked partial because IfExists changes missing-key semantics.
    let deny = &policy.rules[5];
    assert_eq!(deny.status, ImportStatus::Partial);
    assert!(children(&deny.body)
        .iter()
        .any(|node| matches!(node.kind, NodeKind::Not { .. })));
    let cases: Vec<_> = children(&deny.body).iter().filter_map(condition).collect();
    assert_eq!(cases[0].operator, "BoolIfExists");
    assert_eq!(cases[0].modifier, ConditionModifier::IfExists);
    assert_eq!(policy.status, ImportStatus::Partial);
}

#[test]
fn unknown_operators_and_fields_are_surfaced_not_dropped() {
    let policy = parse_policy(
        r#"{
            "Statement": [{
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "*",
                "Condition": { "TotallyMadeUp": { "aws:SourceIp": "203.0.113.1" } },
                "FutureField": { "anything": true }
            }]
        }"#,
    )
    .unwrap();
    let rule = &policy.rules[0];
    assert_eq!(rule.status, ImportStatus::Opaque);
    assert_eq!(policy.status, ImportStatus::Opaque);
    assert!(rule.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == "unparsed_statement_field"
            && diagnostic.pointer.as_deref() == Some("/Statement/0/FutureField")
    }));

    let condition_node = children(&rule.body)
        .iter()
        .find(|node| condition(node).is_some())
        .expect("condition node");
    let case = condition(condition_node).unwrap();
    assert_eq!(case.base_operator, ConditionOperator::Opaque);
    assert_eq!(case.operator, "TotallyMadeUp");
    assert_eq!(condition_node.status, ImportStatus::Opaque);
    assert_eq!(condition_node.diagnostics.len(), 1);
    assert_eq!(
        condition_node.diagnostics[0].code,
        "unsupported_condition_operator"
    );
    assert_eq!(
        condition_node.diagnostics[0].fidelity,
        Some(Fidelity::Unsupported)
    );
}

#[test]
fn wildcard_string_like_is_partial() {
    let policy = parse_policy(
        r#"{
            "Statement": {
                "Effect": "Deny",
                "Action": "s3:*",
                "Resource": "*",
                "Condition": { "StringLike": { "s3:prefix": "home/*" } }
            }
        }"#,
    )
    .unwrap();
    let rule = &policy.rules[0];
    assert_eq!(rule.status, ImportStatus::Partial);
    let condition_node = children(&rule.body)
        .iter()
        .find(|node| condition(node).is_some())
        .unwrap();
    let case = condition(condition_node).unwrap();
    assert_eq!(case.base_operator, ConditionOperator::StringLike);
    assert_eq!(case.support_status(), ImportStatus::Partial);
    assert_eq!(
        condition_node.diagnostics[0].code,
        "condition_requires_review"
    );
}

#[test]
fn name_option_overrides_document_metadata() {
    let options = AwsImportOptions {
        name: Some("custom-name".to_string()),
        ..AwsImportOptions::default()
    };
    let policy = parse_policy_with(&example("aws-ec2-readonly.json"), options).unwrap();
    assert_eq!(policy.source.name.as_deref(), Some("custom-name"));
    assert_eq!(policy.source.provider_detail.as_deref(), Some("arn:aws"));
}

#[test]
fn malformed_policies_return_errors_with_pointers() {
    let cases = [
        (r#"{"Statement": []}"#, "/Statement", "nonempty Statement"),
        (
            r#"{"Statement": [{"Action": "s3:*", "Resource": "*"}]}"#,
            "/Statement/0/Effect",
            "Effect",
        ),
        (
            r#"{"Statement": [{"Effect": "Maybe", "Action": "s3:*", "Resource": "*"}]}"#,
            "/Statement/0/Effect",
            "Effect must be",
        ),
        (
            r#"{"Statement": [{"Effect": "Allow", "Resource": "*"}]}"#,
            "/Statement/0",
            "exactly one of Action or NotAction",
        ),
        (
            r#"{"Statement": [{"Effect": "Allow", "Action": "s3:*", "NotAction": "s3:GetObject", "Resource": "*"}]}"#,
            "/Statement/0",
            "Action and NotAction cannot both be present",
        ),
        (
            r#"{"Statement": [{"Effect": "Allow", "Action": "s3:*"}]}"#,
            "/Statement/0",
            "resource or trust-policy principal",
        ),
        (
            r#"{"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*", "Condition": {"StringEquals": {"k": {"nested": "no"}}}}]}"#,
            "/Statement/0/Condition/StringEquals/k",
            "condition value",
        ),
        (
            r#"{"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*", "Principal": "not-a-star"}]}"#,
            "/Statement/0/Principal",
            "Principal",
        ),
        (
            r#"{"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*", "Sid": 7}]}"#,
            "/Statement/0/Sid",
            "Sid must be text",
        ),
    ];
    for (source, expected_pointer, expected_message) in cases {
        let error = parse_policy(source).expect_err(source);
        match error {
            ImportError::Invalid { pointer, message } => {
                assert_eq!(pointer, expected_pointer, "{source}");
                assert!(
                    message.contains(expected_message),
                    "{source}: {message:?} does not contain {expected_message:?}"
                );
            }
            other => panic!("{source}: expected Invalid, got {other}"),
        }
    }

    let error = parse_policy("{not json").unwrap_err();
    assert!(matches!(error, ImportError::Json(_)), "{error}");

    let error = parse_policy(r#"{"Statement":[{"Effect":"Allow","Action":"s3:*","Action":"s3:GetObject","Resource":"*"}]}"#).unwrap_err();
    assert!(
        error.to_string().contains("duplicate JSON key `Action`"),
        "{error}"
    );

    let error = parse_policy("[]").unwrap_err();
    assert!(matches!(error, ImportError::NotAnObject));
}
