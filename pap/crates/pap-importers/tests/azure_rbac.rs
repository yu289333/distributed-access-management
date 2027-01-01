use std::path::PathBuf;

use pap_importers::azure_rbac::{
    parse_policy, parse_policy_with, AzureImportOptions, DENY_ASSIGNMENT_FORMAT, RBAC_FORMAT,
};
use pap_importers::ImportError;
use pap_ir::{
    Combiner, ConditionOperator, Fidelity, ImportStatus, Leaf, Node, NodeKind, Provider, RuleEffect,
};

fn example(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../examples")
        .join(name);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn children(node: &Node) -> &[Node] {
    match &node.kind {
        NodeKind::And { children } | NodeKind::Or { children } => children,
        _ => &[],
    }
}

fn find_condition(node: &Node) -> Option<&Node> {
    if matches!(node.kind, NodeKind::Leaf(Leaf::Condition(_))) {
        return Some(node);
    }
    match &node.kind {
        NodeKind::And { children } | NodeKind::Or { children } => {
            children.iter().find_map(find_condition)
        }
        NodeKind::Not { child } => find_condition(child),
        _ => None,
    }
}

/// Evaluate a permission tree over a single action name. Scope/principal
/// leaves are treated as unconstrained (true) so the permission algebra can
/// be checked in isolation.
fn allows(node: &Node, action: &str) -> bool {
    match &node.kind {
        NodeKind::And { children } => children.iter().all(|child| allows(child, action)),
        NodeKind::Or { children } => children.iter().any(|child| allows(child, action)),
        NodeKind::Not { child } => !allows(child, action),
        NodeKind::Leaf(Leaf::Action { values }) => values.iter().any(|value| value == action),
        NodeKind::Leaf(_) => true,
    }
}

#[test]
fn azure_role_examples_import_and_round_trip() {
    let roles = [
        "azure-classic-vm-role.json",
        "azure-log-analytics-contributor.json",
        "azure-managed-application-contributor.json",
        "azure-powershell-web-app.json",
        "azure-spring-role.json",
    ];
    for name in roles {
        let policy = parse_policy(&example(name)).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(policy.provider, Provider::Azure, "{name}");
        assert_eq!(policy.combiner, Combiner::PermitOverrides, "{name}");
        assert_eq!(policy.rules.len(), 1, "{name}");
        assert_eq!(policy.rules[0].effect, RuleEffect::Permit, "{name}");
        assert_eq!(policy.source.format, RBAC_FORMAT, "{name}");
        assert_eq!(policy.status, ImportStatus::Supported, "{name}");
        let json = serde_json::to_string(&policy).unwrap();
        let decoded: pap_ir::Policy = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, policy, "{name}");
    }
}

#[test]
fn classic_role_is_actions_and_scope() {
    let policy = parse_policy(&example("azure-classic-vm-role.json")).unwrap();
    assert_eq!(
        policy.source.name.as_deref(),
        Some("Classic Virtual Machine Contributor")
    );
    assert_eq!(
        policy.source.id.as_deref(),
        Some("/subscriptions/{subscriptionId}/providers/Microsoft.Authorization/roleDefinitions/d73bb868-a0df-4d4d-bd69-98a00b01fccb")
    );
    assert_eq!(
        policy.source.provider_detail.as_deref(),
        Some("Microsoft.Authorization/roleDefinitions")
    );
    assert!(policy.source.wrappers.is_empty());

    let body = children(&policy.rules[0].body);
    assert_eq!(body.len(), 2, "actions leaf + assignableScopes leaf");
    let NodeKind::Leaf(Leaf::Action { values }) = &body[0].kind else {
        panic!("actions leaf expected");
    };
    assert_eq!(values.len(), 17);
    assert_eq!(body[0].pointer.as_deref(), Some("/permissions/0/actions"));
    let NodeKind::Leaf(Leaf::Scope { values }) = &body[1].kind else {
        panic!("scope leaf expected");
    };
    assert_eq!(values, &vec!["/".to_string()]);
    assert_eq!(body[1].pointer.as_deref(), Some("/assignableScopes"));
    assert_eq!(allows(&policy.rules[0].body, "Microsoft.Support/*"), true);
    assert_eq!(
        allows(&policy.rules[0].body, "Microsoft.Compute/unknown/read"),
        false
    );
}

#[test]
fn properties_wrapper_is_traversed_and_pointers_include_it() {
    let policy = parse_policy(&example("azure-managed-application-contributor.json")).unwrap();
    assert_eq!(policy.source.wrappers, vec!["properties".to_string()]);
    assert_eq!(
        policy.source.name.as_deref(),
        Some("Managed Application Contributor Role")
    );
    assert_eq!(policy.rules[0].pointer.as_deref(), Some("/properties"));
    let body = children(&policy.rules[0].body);
    assert_eq!(
        body[0].pointer.as_deref(),
        Some("/properties/permissions/0/actions")
    );
    let NodeKind::Leaf(Leaf::Action { values }) = &body[0].kind else {
        panic!("actions leaf expected");
    };
    assert_eq!(values[0], "*/read");
    assert_eq!(
        body[1].pointer.as_deref(),
        Some("/properties/assignableScopes")
    );
}

#[test]
fn data_actions_only_role_has_no_empty_action_branch() {
    let policy = parse_policy(&example("azure-spring-role.json")).unwrap();
    let body = children(&policy.rules[0].body);
    assert_eq!(body.len(), 2);
    let NodeKind::Leaf(Leaf::Action { values }) = &body[0].kind else {
        panic!("dataActions should be an action leaf");
    };
    assert_eq!(values.len(), 3);
    assert_eq!(
        body[0].pointer.as_deref(),
        Some("/permissions/0/dataActions")
    );
    assert!(values
        .iter()
        .all(|value| value.starts_with("Microsoft.AppPlatform/")));
    assert!(allows(
        &policy.rules[0].body,
        "Microsoft.AppPlatform/Spring/eurekaService/read"
    ));
    assert!(!allows(
        &policy.rules[0].body,
        "Microsoft.ClassicCompute/domainNames/*"
    ));
}

#[test]
fn powershell_flat_role_is_supported() {
    let policy = parse_policy(&example("azure-powershell-web-app.json")).unwrap();
    assert_eq!(policy.source.name.as_deref(), Some("Web App Contributor"));
    assert!(policy.source.wrappers.is_empty());
    let body = children(&policy.rules[0].body);
    assert_eq!(body.len(), 2);
    assert_eq!(body[0].pointer.as_deref(), Some("/Actions"));
    assert_eq!(body[1].pointer.as_deref(), Some("/AssignableScopes"));
    let NodeKind::Leaf(Leaf::Scope { values }) = &body[1].kind else {
        panic!("scope leaf expected");
    };
    assert_eq!(values.len(), 3);
}

#[test]
fn not_actions_are_set_difference_not_positive_grants() {
    let policy = parse_policy(
        r#"{
            "assignableScopes": ["/subscriptions/x"],
            "permissions": [{
                "actions": ["a", "b"],
                "notActions": ["b"],
                "dataActions": ["d1", "d2"],
                "notDataActions": ["d2"]
            }]
        }"#,
    )
    .unwrap();
    assert_eq!(policy.source.format, RBAC_FORMAT);
    let rule = &policy.rules[0];
    assert_eq!(rule.status, ImportStatus::Supported);

    let body = children(&rule.body);
    assert_eq!(body.len(), 2, "permission expression + scope");
    let permission_expr = &body[0];
    let branches = children(permission_expr);
    assert_eq!(branches.len(), 2, "actions branch and dataActions branch");
    assert!(matches!(permission_expr.kind, NodeKind::Or { .. }));

    for branch in branches {
        let clauses = children(branch);
        assert_eq!(clauses.len(), 2, "positive leaf + NOT(negative leaf)");
        assert!(matches!(branch.kind, NodeKind::And { .. }));
        assert!(matches!(clauses[1].kind, NodeKind::Not { .. }));
    }

    // Semantics: (a,b) - b = {a}; (d1,d2) - d2 = {d1}.
    assert!(allows(&rule.body, "a"));
    assert!(!allows(&rule.body, "b"));
    assert!(allows(&rule.body, "d1"));
    assert!(!allows(&rule.body, "d2"));
    assert!(!allows(&rule.body, "z"));
}

#[test]
fn two_permission_blocks_are_unioned() {
    let policy = parse_policy(
        r#"{
            "assignableScopes": ["/"],
            "permissions": [
                {"actions": ["a"], "notActions": [], "dataActions": [], "notDataActions": []},
                {"actions": ["b"], "notActions": ["b"], "dataActions": [], "notDataActions": []}
            ]
        }"#,
    )
    .unwrap();
    let rule = &policy.rules[0];
    assert!(allows(&rule.body, "a"));
    assert!(!allows(&rule.body, "b"));
    assert!(matches!(children(&rule.body)[0].kind, NodeKind::Or { .. }));
    assert_eq!(
        children(&rule.body)[0].pointer.as_deref(),
        Some("/permissions")
    );
}

#[test]
fn abac_condition_is_preserved_but_marked_opaque() {
    let policy = parse_policy(
        r#"{
            "assignableScopes": ["/"],
            "permissions": [{
                "actions": ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"],
                "notActions": [],
                "dataActions": [],
                "notDataActions": [],
                "condition": "@Resource[Microsoft.Storage/storageAccounts/blobServices/containers:name] StringEquals 'logs'",
                "conditionVersion": "2.0"
            }]
        }"#,
    )
    .unwrap();
    let rule = &policy.rules[0];
    assert_eq!(rule.status, ImportStatus::Opaque);
    assert_eq!(policy.status, ImportStatus::Opaque);

    let condition_node = find_condition(&rule.body).expect("condition leaf");
    let NodeKind::Leaf(Leaf::Condition(condition)) = &condition_node.kind else {
        unreachable!()
    };
    assert_eq!(condition.operator, "AzureABAC");
    assert_eq!(condition.base_operator, ConditionOperator::Opaque);
    assert_eq!(condition.condition_raw_type.as_deref(), Some("azure_abac"));
    assert!(condition
        .condition_raw
        .as_deref()
        .unwrap()
        .contains("StringEquals"));
    assert_eq!(condition_node.status, ImportStatus::Opaque);
    assert_eq!(condition_node.diagnostics[0].code, "azure_abac_condition");
    assert_eq!(
        condition_node.diagnostics[0].fidelity,
        Some(Fidelity::Unsupported)
    );
}

#[test]
fn negative_list_without_positive_list_warns() {
    let policy = parse_policy(
        r#"{
            "assignableScopes": ["/"],
            "permissions": [{
                "actions": [],
                "notActions": ["b"],
                "dataActions": ["d"],
                "notDataActions": []
            }]
        }"#,
    )
    .unwrap();
    let rule = &policy.rules[0];
    assert!(allows(&rule.body, "d"));
    assert!(!allows(&rule.body, "b"));
    // The warning is attached to the permission block that contains the
    // permission expression.
    let mut found = false;
    let mut stack = vec![&rule.body];
    while let Some(node) = stack.pop() {
        if node.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "negative_without_positive"
                && diagnostic.pointer.as_deref() == Some("/permissions/0/notActions")
        }) {
            found = true;
        }
        stack.extend(children(node));
    }
    assert!(found, "missing negative_without_positive diagnostic");
    assert_eq!(rule.status, ImportStatus::Partial);
}

#[test]
fn deny_assignment_imports_as_a_deny_rule() {
    let policy = parse_policy(
        r#"{
            "id": "/subscriptions/s/providers/Microsoft.Authorization/denyAssignments/da1",
            "type": "Microsoft.Authorization/denyAssignments",
            "name": "da1",
            "properties": {
                "denyAssignmentName": "Deny Foo",
                "scope": "/subscriptions/s",
                "principals": [{"id": "p1", "type": "User"}, {"id": "p2"}],
                "excludePrincipals": [{"id": "p3"}],
                "permissions": [{
                    "actions": ["Microsoft.Foo/*"],
                    "notActions": ["Microsoft.Foo/read"],
                    "dataActions": [],
                    "notDataActions": []
                }]
            }
        }"#,
    )
    .unwrap();
    assert_eq!(policy.provider, Provider::Azure);
    assert_eq!(policy.source.format, DENY_ASSIGNMENT_FORMAT);
    assert_eq!(policy.source.name.as_deref(), Some("Deny Foo"));
    assert_eq!(policy.combiner, Combiner::DenyOverrides);
    let rule = &policy.rules[0];
    assert_eq!(rule.effect, RuleEffect::Deny);
    assert_eq!(rule.status, ImportStatus::Supported);

    let body = children(&rule.body);
    assert_eq!(
        body.len(),
        4,
        "principal, excluded principal, permissions, scope"
    );
    let NodeKind::Leaf(Leaf::Principal { principals }) = &body[0].kind else {
        panic!("principal leaf expected");
    };
    assert_eq!(
        principals.entries.get("Principal").unwrap(),
        &vec!["p1".to_string(), "p2".to_string()]
    );
    assert_eq!(body[0].pointer.as_deref(), Some("/properties/principals"));
    let NodeKind::Not { child } = &body[1].kind else {
        panic!("excludePrincipals should be NOT(principal leaf)");
    };
    assert_eq!(
        child.pointer.as_deref(),
        Some("/properties/excludePrincipals")
    );
    assert!(allows(&body[2], "Microsoft.Foo/*"));
    assert!(!allows(&body[2], "Microsoft.Foo/read"));
    let NodeKind::Leaf(Leaf::Scope { values }) = &body[3].kind else {
        panic!("scope leaf expected");
    };
    assert_eq!(values, &vec!["/subscriptions/s".to_string()]);
}

#[test]
fn policy_definitions_and_assignments_are_rejected_explicitly() {
    let error = parse_policy(&example("azure-audit-vm.json")).unwrap_err();
    match error {
        ImportError::Invalid { pointer, message } => {
            assert_eq!(pointer, "root");
            assert!(message.contains("Policy definitions"), "{message}");
        }
        other => panic!("expected Invalid, got {other}"),
    }

    let assignment = r#"{
        "type": "Microsoft.Authorization/policyAssignments",
        "properties": {"policyDefinitionId": "/providers/foo"}
    }"#;
    let error = parse_policy(assignment).unwrap_err();
    assert!(error.to_string().contains("Policy assignments"), "{error}");
}

#[test]
fn malformed_roles_report_pointer_errors() {
    let cases = [
        (
            r#"{"assignableScopes": ["/"]}"#,
            "root",
            "requires a nonempty permissions array or Actions/DataActions",
        ),
        (r#"{"permissions": []}"#, "/permissions", "nonempty array"),
        (
            r#"{"permissions": [{"actions": "not-an-array"}]}"#,
            "/permissions/0/actions",
            "must be an array",
        ),
        (
            r#"{"permissions": [{"actions": ["ok", 3]}]}"#,
            "/permissions/0/actions/1",
            "nonempty strings",
        ),
        (
            r#"{"permissions": [{"condition": ""}]}"#,
            "/permissions/0/condition",
            "nonempty text",
        ),
    ];
    for (source, expected_pointer, expected_message) in cases {
        let error = parse_policy(source).expect_err(source);
        match error {
            ImportError::Invalid { pointer, message } => {
                assert_eq!(pointer, expected_pointer, "{source}");
                assert!(
                    message.contains(expected_message),
                    "{source}: {message:?} lacks {expected_message:?}"
                );
            }
            other => panic!("{source}: expected Invalid, got {other}"),
        }
    }

    let error = parse_policy("{oops").unwrap_err();
    assert!(matches!(error, ImportError::Json(_)), "{error}");
}

#[test]
fn name_option_overrides_role_name() {
    let policy = parse_policy_with(
        &example("azure-spring-role.json"),
        AzureImportOptions {
            name: Some("renamed".to_string()),
        },
    )
    .unwrap();
    assert_eq!(policy.source.name.as_deref(), Some("renamed"));
    assert_eq!(policy.rules[0].id.as_deref(), Some("renamed"));
}
