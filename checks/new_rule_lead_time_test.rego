package checks_test

import rego.v1

import data.checks
import data.lib.assertions

now_ns := 1790000000000000000
lead_days := 56

_annotation(file, row, short_name, effective_on, kind) := {
	"annotations": {
		"scope": "rule",
		"custom": {
			"short_name": short_name,
			"effective_on": effective_on,
		},
	},
	"location": {
		"file": file,
		"row": row,
	},
	"path": sprintf("data.test.%s", [kind]),
}

_snapshot(annotations) := {
	"namespaces": {"data.test": [
		"policy/release/test.rego",
		"policy/lib/test.rego",
		"policy/release/test_test.rego",
		"other/test.rego",
	]},
	"annotations": annotations,
}

_lead_time_input(before_annotations, current_annotations) := {
	"before": _snapshot(before_annotations),
	"current": _snapshot(current_annotations),
	"now_ns": now_ns,
	"lead_days": lead_days,
}

test_eligible_rules_includes_only_deny_and_warn_policy_rules if {
	annotations := [
		_annotation("policy/release/test.rego", 10, "deny_rule", "2020-01-01T00:00:00Z", "deny"),
		_annotation("policy/release/test.rego", 20, "warn_rule", "2020-01-01T00:00:00Z", "warn"),
		_annotation("policy/release/test.rego", 30, "allow_rule", "2020-01-01T00:00:00Z", "allow"),
		_annotation("policy/release/test.rego", 40, "helper_rule", "2020-01-01T00:00:00Z", "helper"),
		_annotation("policy/lib/test.rego", 50, "library_rule", "2020-01-01T00:00:00Z", "deny"),
		_annotation("policy/release/test_test.rego", 60, "test_rule", "2020-01-01T00:00:00Z", "deny"),
		_annotation("other/test.rego", 70, "other_rule", "2020-01-01T00:00:00Z", "deny"),
	]

	assertions.assert_equal(
		{"data.test.deny_rule", "data.test.warn_rule"},
		checks._eligible_rule_keys(_snapshot(annotations)),
	)
}

test_eligible_rules_accepts_opa_inspect_path_string if {
	report := {
		"namespaces": {"data.release.maven_repos": ["policy/release/maven_repos/maven_repos.rego"]},
		"annotations": [{
			"annotations": {
				"scope": "rule",
				"custom": {"short_name": "policy_data_missing_new"},
			},
			"location": {
				"file": "policy/release/maven_repos/maven_repos.rego",
				"row": 31,
			},
			"path": "data.release.maven_repos.deny",
		}],
	}

	assertions.assert_equal(
		{"data.release.maven_repos.policy_data_missing_new"},
		checks._eligible_rule_keys(report),
	)
}

test_eligible_rules_accepts_opa_inspect_path_array if {
	report := {
		"namespaces": {"data.release.maven_repos": ["policy/release/maven_repos/maven_repos.rego"]},
		"annotations": [{
			"annotations": {
				"scope": "rule",
				"custom": {"short_name": "policy_data_missing_new"},
			},
			"location": {
				"file": "policy/release/maven_repos/maven_repos.rego",
				"row": 31,
			},
			"path": [
				{"type": "var", "value": "data"},
				{"type": "string", "value": "release"},
				{"type": "string", "value": "maven_repos"},
				{"type": "string", "value": "deny"},
			],
		}],
	}

	assertions.assert_equal(
		{"data.release.maven_repos.policy_data_missing_new"},
		checks._eligible_rule_keys(report),
	)
}

test_new_rules_excludes_rules_in_before_snapshot if {
	before := [_annotation("policy/release/test.rego", 10, "existing_rule", "2020-01-01T00:00:00Z", "deny")]
	current := [
		_annotation("policy/release/moved.rego", 20, "existing_rule", "2020-01-01T00:00:00Z", "deny"),
		_annotation("policy/release/test.rego", 30, "new_rule", "2027-01-01T00:00:00Z", "warn"),
	]

	new_rules := checks._new_rules(_snapshot(before), _snapshot(current))
	new_rule_keys := {rule.key | some rule in new_rules}
	assertions.assert_equal({"data.test.new_rule"}, new_rule_keys)
}

test_new_rule_lead_time_violation_missing_effective_on if {
	before := [_annotation("policy/release/test.rego", 10, "existing_rule", "2020-01-01T00:00:00Z", "deny")]
	current := [_annotation("policy/release/test.rego", 30, "missing_rule", "", "deny")]

	expected := {"ERROR: new rule data.test.missing_rule at policy/release/test.rego:30 is missing effective_on; it must be at least 56 days in the future"}
	assertions.assert_equal(
		expected,
		checks.new_rule_lead_time_violation,
	) with input as _lead_time_input(before, current)
}

test_new_rule_lead_time_violation_invalid_effective_on if {
	before := []
	current := [_annotation("policy/release/test.rego", 30, "invalid_rule", "not-a-timestamp", "warn")]

	expected := {`ERROR: new rule data.test.invalid_rule at policy/release/test.rego:30 has invalid effective_on "not-a-timestamp"; it must be an RFC3339 timestamp at least 56 days in the future`}
	assertions.assert_equal(
		expected,
		checks.new_rule_lead_time_violation,
	) with input as _lead_time_input(before, current)
}

test_new_rule_lead_time_violation_effective_on_too_soon if {
	before := []
	current := [_annotation("policy/release/test.rego", 30, "early_rule", "2026-11-16T14:13:19Z", "deny")]

	expected := {"ERROR: new rule data.test.early_rule at policy/release/test.rego:30 has effective_on 2026-11-16T14:13:19Z; it must be at least 56 days in the future"}
	assertions.assert_equal(
		expected,
		checks.new_rule_lead_time_violation,
	) with input as _lead_time_input(before, current)
}

test_new_rule_lead_time_allows_exact_deadline if {
	before := []
	current := [_annotation("policy/release/test.rego", 30, "boundary_rule", "2026-11-16T14:13:20Z", "deny")]

	assertions.assert_empty(checks.new_rule_lead_time_violation) with input as _lead_time_input(before, current)
}

test_new_rule_lead_time_ignores_existing_rules_and_valid_future_rules if {
	before := [_annotation("policy/release/test.rego", 10, "existing_rule", "2020-01-01T00:00:00Z", "deny")]
	current := [
		_annotation("policy/release/test.rego", 10, "existing_rule", "2020-01-01T00:00:00Z", "deny"),
		_annotation("policy/release/test.rego", 30, "future_rule", "2026-11-16T14:13:21Z", "warn"),
	]

	assertions.assert_empty(checks.new_rule_lead_time_violation) with input as _lead_time_input(before, current)
}
