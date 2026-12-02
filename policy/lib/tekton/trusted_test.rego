package lib.tekton_test

import rego.v1

import data.lib.assertions
import data.lib.tekton
import data.lib.time as time_lib

# #############################################################################
# TRUSTED TASK LIBRARY TESTS
# #############################################################################
#
# Test organization:
# - SHARED HELPERS: Tests for functions used by both systems
# - ROUTING LAYER: Tests for is_trusted_task and untrusted_task_refs
# - RULES SYSTEM: Tests for trusted_task_rules functionality
# - LEGACY SYSTEM: Tests for trusted_tasks functionality (DELETE when removing legacy)
#
# Test data:
# - trusted_tasks (at bottom): LEGACY test data - DELETE when removing legacy
# - trusted_task_rules_* variables: RULES test data - keep
#
# #############################################################################

# Helper to create a mock bundle_manifests map for testing
# bundle_ref: the bundle reference (e.g., "registry.local/trusty:1.0@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700")
# version: the version annotation value (e.g., "1.0")
# regal ignore:line-length
_mock_bundle_manifests(bundle_ref, version) := {bundle_ref: {"annotations": {"org.opencontainers.image.version": version}}}

# Empty bundle_manifests for tests that don't need version checking
_empty_bundle_manifests := {}

# =============================================================================
# SHARED HELPERS TESTS
# =============================================================================

test_unpinned_task_references if {
	tasks := [
		trusted_bundle_task,
		unpinned_bundle_task,
		trusted_git_task,
		unpinned_git_task,
	]

	expected := {unpinned_bundle_task, unpinned_git_task}

	assertions.assert_equal(expected, tekton.unpinned_task_references(tasks)) with data.trusted_tasks as trusted_tasks
}

# =============================================================================
# BEGIN LEGACY SYSTEM TESTS (trusted_tasks)
# DELETE THIS SECTION when removing legacy support.
# =============================================================================

test_missing_trusted_tasks_data if {
	assertions.assert_equal(true, tekton.missing_trusted_tasks_data)

	assertions.assert_equal(false, tekton.missing_trusted_tasks_data) with data.trusted_tasks as trusted_tasks
}

test_task_expiry_warnings_after if {
	# default
	assertions.assert_equal(0, tekton.task_expiry_warnings_after)

	# with rule data
	assertions.assert_equal(
		time.add_date(
			time_lib.effective_current_time_ns, 0, 0,
			16,
		),
		tekton.task_expiry_warnings_after,
	) with data.rule_data.task_expiry_warning_days as 16
}

test_expiry_of if {
	# defaults
	# regal ignore:line-length
	assertions.assert_equal("2099-01-01T00:00:00Z", time.format(tekton.expiry_of(same_date_trusted_bundle_task))) with data.trusted_tasks as trusted_tasks
	not tekton.expiry_of(newest_trusted_bundle_task) with data.trusted_tasks as trusted_tasks

	# regal ignore:line-length
	assertions.assert_equal("2099-01-01T00:00:00Z", time.format(tekton.expiry_of(outdated_trusted_bundle_task))) with data.trusted_tasks as trusted_tasks
	not tekton.expiry_of(newest_trusted_git_task) with data.trusted_tasks as trusted_tasks

	# regal ignore:line-length
	assertions.assert_equal("2099-01-01T00:00:00Z", time.format(tekton.expiry_of(outdated_trusted_git_task))) with data.trusted_tasks as trusted_tasks

	# when running far in the future without the grace period
	# regal ignore:line-length
	assertions.assert_equal("2099-01-01T00:00:00Z", time.format(tekton.expiry_of(same_date_trusted_bundle_task))) with data.trusted_tasks as trusted_tasks
		with data.config.policy.when_ns as time.parse_rfc3339_ns("2098-12-25T00:00:00Z")
	not tekton.expiry_of(newest_trusted_bundle_task) with data.trusted_tasks as trusted_tasks
		with data.config.policy.when_ns as time.parse_rfc3339_ns("2098-12-25T00:00:00Z")

	# regal ignore:line-length
	assertions.assert_equal("2099-01-01T00:00:00Z", time.format(tekton.expiry_of(outdated_trusted_bundle_task))) with data.trusted_tasks as trusted_tasks
		with data.config.policy.when_ns as time.parse_rfc3339_ns("2098-12-25T00:00:00Z")
	not tekton.expiry_of(newest_trusted_git_task) with data.trusted_tasks as trusted_tasks
		with data.config.policy.when_ns as time.parse_rfc3339_ns("2098-12-25T00:00:00Z")

	# regal ignore:line-length
	assertions.assert_equal("2099-01-01T00:00:00Z", time.format(tekton.expiry_of(outdated_trusted_git_task))) with data.trusted_tasks as trusted_tasks
		with data.config.policy.when_ns as time.parse_rfc3339_ns("2098-12-25T00:00:00Z")

	# when running far in the future within the grace period
	# regal ignore:line-length
	assertions.assert_equal("2099-01-01T00:00:00Z", time.format(tekton.expiry_of(same_date_trusted_bundle_task))) with data.trusted_tasks as trusted_tasks
		with data.config.policy.when_ns as time.parse_rfc3339_ns("2098-12-25T00:00:00Z")
		with data.rule_data.task_expiry_warning_days as 6
	not tekton.expiry_of(newest_trusted_bundle_task) with data.trusted_tasks as trusted_tasks
		with data.config.policy.when_ns as time.parse_rfc3339_ns("2098-12-25T00:00:00Z")
		with data.rule_data.task_expiry_warning_days as 6

	# regal ignore:line-length
	assertions.assert_equal("2099-01-01T00:00:00Z", time.format(tekton.expiry_of(outdated_trusted_bundle_task))) with data.trusted_tasks as trusted_tasks
		with data.config.policy.when_ns as time.parse_rfc3339_ns("2098-12-25T00:00:00Z")
		with data.rule_data.task_expiry_warning_days as 6
	not tekton.expiry_of(newest_trusted_git_task) with data.trusted_tasks as trusted_tasks
		with data.config.policy.when_ns as time.parse_rfc3339_ns("2098-12-25T00:00:00Z")
		with data.rule_data.task_expiry_warning_days as 6

	# regal ignore:line-length
	assertions.assert_equal("2099-01-01T00:00:00Z", time.format(tekton.expiry_of(outdated_trusted_git_task))) with data.trusted_tasks as trusted_tasks
		with data.config.policy.when_ns as time.parse_rfc3339_ns("2098-12-25T00:00:00Z")
		with data.rule_data.task_expiry_warning_days as 6

	# when running far in the future outside the grace period
	not tekton.expiry_of(same_date_trusted_bundle_task) with data.trusted_tasks as trusted_tasks
		with data.config.policy.when_ns as time.parse_rfc3339_ns("2098-12-25T00:00:00Z")
		with data.rule_data.task_expiry_warning_days as 7
	not tekton.expiry_of(newest_trusted_bundle_task) with data.trusted_tasks as trusted_tasks
		with data.config.policy.when_ns as time.parse_rfc3339_ns("2098-12-25T00:00:00Z")
		with data.rule_data.task_expiry_warning_days as 7
	not tekton.expiry_of(outdated_trusted_bundle_task) with data.trusted_tasks as trusted_tasks
		with data.config.policy.when_ns as time.parse_rfc3339_ns("2098-12-25T00:00:00Z")
		with data.rule_data.task_expiry_warning_days as 7
	not tekton.expiry_of(newest_trusted_git_task) with data.trusted_tasks as trusted_tasks
		with data.config.policy.when_ns as time.parse_rfc3339_ns("2098-12-25T00:00:00Z")
		with data.rule_data.task_expiry_warning_days as 7
	not tekton.expiry_of(outdated_trusted_git_task) with data.trusted_tasks as trusted_tasks
		with data.config.policy.when_ns as time.parse_rfc3339_ns("2098-12-25T00:00:00Z")
		with data.rule_data.task_expiry_warning_days as 7
}

# =============================================================================
# ROUTING LAYER TESTS
# Tests for unified functions that route to appropriate system.
# =============================================================================

test_untrusted_task_refs if {
	tasks := [
		trusted_bundle_task,
		untrusted_bundle_task,
		expired_trusted_bundle_task,
		trusted_git_task,
		untrusted_git_task,
		expired_trusted_git_task,
	]

	expected := {untrusted_bundle_task, expired_trusted_bundle_task, untrusted_git_task, expired_trusted_git_task}

	# regal ignore:line-length
	assertions.assert_equal(expected, tekton.untrusted_task_refs(tasks, _empty_bundle_manifests)) with data.trusted_tasks as trusted_tasks
}

# Test untrusted_task_refs routing to rules system when trusted_task_rules data is present
test_untrusted_task_refs_routes_to_rules if {
	tasks := [trusted_bundle_task, untrusted_bundle_task]

	# Allow trusted_bundle_task pattern, deny nothing
	task_rules := {
		"allow": {"trusty-tasks": [{"pattern": "oci://registry.local/trusty:*"}]},
		"deny": {},
	}

	# untrusted_bundle_task should be untrusted (doesn't match allow pattern)
	expected := {untrusted_bundle_task}

	# regal ignore:line-length
	assertions.assert_equal(expected, tekton.untrusted_task_refs(tasks, _empty_bundle_manifests)) with data.rule_data.trusted_task_rules as task_rules
		with data.rule_data.trusted_task_rules_enabled as true
}

test_trusted_task_rules_enabled_toggle if {
	task_rules := {
		"allow": {"trusty-tasks": [{"pattern": "oci://registry.local/*"}]},
		"deny": {},
	}

	# With toggle true, rules system is active
	assertions.assert_equal(false, tekton.missing_trusted_task_rules_data) with data.rule_data.trusted_task_rules as task_rules
		with data.rule_data.trusted_task_rules_enabled as true

	# With toggle false (default), rules system is disabled even when rules data is present
	assertions.assert_equal(true, tekton.missing_trusted_task_rules_data) with data.rule_data.trusted_task_rules as task_rules

	# With toggle explicitly false, rules system is disabled
	assertions.assert_equal(true, tekton.missing_trusted_task_rules_data) with data.rule_data.trusted_task_rules as task_rules
		with data.rule_data.trusted_task_rules_enabled as false
}

test_trusted_task_rules_enabled_routing if {
	task_rules := {
		"allow": {"trusty-tasks": [{"pattern": "oci://registry.local/*"}]},
		"deny": {},
	}

	# With rules enabled, trusted_bundle_task matches via rules system
	tekton.is_trusted_task(trusted_bundle_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as task_rules
		with data.rule_data.trusted_task_rules_enabled as true

	# With rules disabled, falls back to legacy trusted_tasks
	tekton.is_trusted_task(trusted_bundle_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as task_rules
		with data.rule_data.trusted_task_rules_enabled as true
		with data.rule_data.trusted_task_rules_enabled as false
		with data.trusted_tasks as trusted_tasks

	# With rules disabled and no legacy data, task is untrusted
	not tekton.is_trusted_task(trusted_bundle_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as task_rules
		with data.rule_data.trusted_task_rules_enabled as true
		with data.rule_data.trusted_task_rules_enabled as false
}

test_trusted_task_rules_enabled_data_errors if {
	# Valid boolean values should pass
	assertions.assert_empty(tekton.data_errors) with data.rule_data.trusted_task_rules_enabled as true
	assertions.assert_empty(tekton.data_errors) with data.rule_data.trusted_task_rules_enabled as false

	# Non-boolean values should fail
	assertions.assert_equal(tekton.data_errors, {{
		"message": "trusted_task_rules_enabled: Invalid type. Expected: boolean, given: string",
		"severity": "failure",
	}}) with data.rule_data.trusted_task_rules_enabled as "false"

	assertions.assert_equal(tekton.data_errors, {{
		"message": "trusted_task_rules_enabled: Invalid type. Expected: boolean, given: integer",
		"severity": "failure",
	}}) with data.rule_data.trusted_task_rules_enabled as 0
}

test_is_trusted_task if {
	tekton.is_trusted_task(trusted_bundle_task, _empty_bundle_manifests) with data.trusted_tasks as trusted_tasks
	tekton.is_trusted_task(trusted_git_task, _empty_bundle_manifests) with data.trusted_tasks as trusted_tasks

	not tekton.is_trusted_task(untrusted_bundle_task, _empty_bundle_manifests) with data.trusted_tasks as trusted_tasks
	not tekton.is_trusted_task(untrusted_git_task, _empty_bundle_manifests) with data.trusted_tasks as trusted_tasks
	not tekton.is_trusted_task(expired_trusted_git_task, _empty_bundle_manifests) with data.trusted_tasks as trusted_tasks

	# regal ignore:line-length
	not tekton.is_trusted_task(expired_trusted_bundle_task, _empty_bundle_manifests) with data.trusted_tasks as trusted_tasks
}

# =============================================================================
# RULES SYSTEM TESTS (trusted_task_rules)
# Tests for pattern-based allow/deny rules.
# =============================================================================

test_is_trusted_task_with_rules if {
	# Test with trusted_task_rules using allow/deny patterns
	trusted_task_rules := {
		"allow": {"konflux-tasks": [
			{"pattern": "oci://quay.io/konflux-ci/tekton-catalog/*"},
			{"pattern": "oci://registry.local/*"},
			{
				"pattern": "oci://quay.io/konflux-ci/another-catalog/allow-task-constrained",
				"versions": [">1.2.3", "<2"],
			},
		]},
		"deny": {"deprecated-tasks": [
			{"pattern": "oci://quay.io/konflux-ci/tekton-catalog/task-buildah*"},
			{
				"pattern": "oci://quay.io/konflux-ci/tekton-catalog/deny-task-constrained",
				"versions": ["<=1", ">1.2.3"],
			},
		]},
	}

	# Task that matches allow rule should be trusted
	allowed_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "quay.io/konflux-ci/tekton-catalog/task-something:0.4@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "task-something"},
		{"name": "kind", "value": "task"},
	]}}}
	allowed_task_manifests := _mock_bundle_manifests(
		"quay.io/konflux-ci/tekton-catalog/task-something:0.4@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700",
		"0.4",
	)

	# regal ignore:line-length
	tekton.is_trusted_task(allowed_task, allowed_task_manifests) with data.rule_data.trusted_task_rules as trusted_task_rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Task that matches deny rule should not be trusted (deny takes precedence)
	denied_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "quay.io/konflux-ci/tekton-catalog/task-buildah:0.3@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "task-buildah"},
		{"name": "kind", "value": "task"},
	]}}}
	denied_task_manifests := _mock_bundle_manifests(
		"quay.io/konflux-ci/tekton-catalog/task-buildah:0.3@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700",
		"0.3",
	)

	# regal ignore:line-length
	not tekton.is_trusted_task(denied_task, denied_task_manifests) with data.rule_data.trusted_task_rules as trusted_task_rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Task that matches allow pattern (registry.local) should be trusted
	# Note: The key format is oci://registry.local/trusty:1.0 (with tag), so pattern oci://registry.local/* matches
	registry_local_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "registry.local/trusty:1.0@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "trusty"},
		{"name": "kind", "value": "task"},
	]}}}
	registry_local_manifests := _mock_bundle_manifests("registry.local/trusty:1.0@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700", "1.0")

	# regal ignore:line-length
	tekton.is_trusted_task(registry_local_task, registry_local_manifests) with data.rule_data.trusted_task_rules as trusted_task_rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Task that doesn't match any allow rule should not be trusted
	# Note: This task uses a different path (untrusted) that doesn't match the pattern
	not_allowed_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "other-registry.io/untrusted:1.0@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "untrusted"},
		{"name": "kind", "value": "task"},
	]}}}
	not_allowed_manifests := _mock_bundle_manifests("other-registry.io/untrusted:1.0@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700", "1.0")

	# regal ignore:line-length
	not tekton.is_trusted_task(not_allowed_task, not_allowed_manifests) with data.rule_data.trusted_task_rules as trusted_task_rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Tasks satisfying at least one deny rule version constraints should be denied
	deny_constrained_task_denied_version := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "quay.io/konflux-ci/tekton-catalog/deny-task-constrained:1.5@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "constrained"},
		{"name": "kind", "value": "task"},
	]}}}

	# regal ignore:line-length
	deny_constrained_denied_manifests := _mock_bundle_manifests("quay.io/konflux-ci/tekton-catalog/deny-task-constrained:1.5@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700", "1.5")

	# regal ignore:line-length
	not tekton.is_trusted_task(deny_constrained_task_denied_version, deny_constrained_denied_manifests) with data.rule_data.trusted_task_rules as trusted_task_rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Task not satisfying any deny rule version constraints should not be denied
	deny_constrained_task_valid_version := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "quay.io/konflux-ci/tekton-catalog/deny-task-constrained:1.2.3@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "constrained"},
		{"name": "kind", "value": "task"},
	]}}}

	# regal ignore:line-length
	deny_constrained_valid_manifests := _mock_bundle_manifests("quay.io/konflux-ci/tekton-catalog/deny-task-constrained:1.2.3@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700", "1.2.3")
	tekton.is_trusted_task(deny_constrained_task_valid_version, deny_constrained_valid_manifests) with data.rule_data.trusted_task_rules as trusted_task_rules # regal ignore:line-length
		with data.rule_data.trusted_task_rules_enabled as true

	# Tasks satisfying all the allow-rule version constraints should be allowed
	allow_constrained_task_valid_version := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "quay.io/konflux-ci/another-catalog/allow-task-constrained:1.5@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "constrained"},
		{"name": "kind", "value": "task"},
	]}}}

	# regal ignore:line-length
	allow_constrained_valid_manifests := _mock_bundle_manifests("quay.io/konflux-ci/another-catalog/allow-task-constrained:1.5@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700", "1.5")
	tekton.is_trusted_task(allow_constrained_task_valid_version, allow_constrained_valid_manifests) with data.rule_data.trusted_task_rules as trusted_task_rules # regal ignore:line-length
		with data.rule_data.trusted_task_rules_enabled as true

	# Tasks *NOT* satisfying all the allow-rule version constraints should be denied
	allow_constrained_task_denied_version := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "quay.io/konflux-ci/another-catalog/allow-task-constrained:1.2.3@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "constrained"},
		{"name": "kind", "value": "task"},
	]}}}

	# regal ignore:line-length
	allow_constrained_denied_manifests := _mock_bundle_manifests("quay.io/konflux-ci/another-catalog/allow-task-constrained:1.2.3@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700", "1.2.3")
	not tekton.is_trusted_task(allow_constrained_task_denied_version, allow_constrained_denied_manifests) with data.rule_data.trusted_task_rules as trusted_task_rules # regal ignore:line-length
		with data.rule_data.trusted_task_rules_enabled as true

	# Task with mismatching versions between ref and manifest annotations.
	# Only the manifest annotation is taken into consideration
	allow_constrained_task_denied_version_mismatching_1 := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "quay.io/konflux-ci/another-catalog/allow-task-constrained:1.5@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "constrained"},
		{"name": "kind", "value": "task"},
	]}}}

	# Manifest has 1.2.3 even though ref has 1.5 - manifest version is used
	# regal ignore:line-length
	mismatch_manifests_1 := _mock_bundle_manifests("quay.io/konflux-ci/another-catalog/allow-task-constrained:1.5@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700", "1.2.3")
	not tekton.is_trusted_task(allow_constrained_task_denied_version_mismatching_1, mismatch_manifests_1) with data.rule_data.trusted_task_rules as trusted_task_rules # regal ignore:line-length
		with data.rule_data.trusted_task_rules_enabled as true

	# Task with mismatching versions between ref and manifest annotations.
	# Only the manifest annotation is taken into consideration
	allow_constrained_task_denied_version_mismatching_2 := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "quay.io/konflux-ci/another-catalog/allow-task-constrained:1.2.3@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "constrained"},
		{"name": "kind", "value": "task"},
	]}}}

	# Manifest has 1.5 even though ref has 1.2.3 - manifest version is used
	# regal ignore:line-length
	mismatch_manifests_2 := _mock_bundle_manifests("quay.io/konflux-ci/another-catalog/allow-task-constrained:1.2.3@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700", "1.5")
	tekton.is_trusted_task(allow_constrained_task_denied_version_mismatching_2, mismatch_manifests_2) with data.rule_data.trusted_task_rules as trusted_task_rules # regal ignore:line-length
		with data.rule_data.trusted_task_rules_enabled as true

	# Digest-only bundle reference (no tag). The key becomes "oci://repo" without tag or digest.
	# Pattern must match the repo without tag/digest components.
	digest_only_rules := {
		"allow": {"registry-local": [{"pattern": "oci://registry.local/*"}]},
		"deny": {"blocked": [{"pattern": "oci://registry.local/crook"}]},
	}

	# Digest-only task: key is "oci://registry.local/trusty" (no tag)
	digest_only_allowed := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "registry.local/trusty@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "trusty"},
		{"name": "kind", "value": "task"},
	]}}}
	tekton.is_trusted_task(digest_only_allowed, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as digest_only_rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Digest-only task matching deny: key is "oci://registry.local/crook" (no tag)
	digest_only_denied := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "registry.local/crook@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "crook"},
		{"name": "kind", "value": "task"},
	]}}}
	not tekton.is_trusted_task(digest_only_denied, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as digest_only_rules
		with data.rule_data.trusted_task_rules_enabled as true
}

test_trusted_task_records if {
	task_ref_expected_matches := {
		"oci://registry.local/trusty:1.0": 3,
		"oci://registry.local/trusty": 3,
		"git+git.local/repo.git//tasks/honest-abe.yaml": 2,
		"git+git.local/repo.git//tasks/untrusted.yaml": 0,
		"oci://reg": 0,
	}

	every ref, expected in task_ref_expected_matches {
		records := tekton.trusted_task_records(ref) with data.trusted_tasks as trusted_tasks
		assertions.assert_equal(expected, count(records))
	}
}

test_unexpired_records if {
	expected_refs_by_index := {
		0: "sha256:1a7e5700000000000000000000000000000000000000000000000000001a7e57",
		1: "sha256:d19e5710000000000000000000000000000000000000000000000000d19e5710",
		2: "sha256:d19e5720000000000000000000000000000000000000000000000000d19e5720",
		3: "sha256:01de5700000000000000000000000000000000000000000000000000001de570",
	}

	# regal ignore:line-length
	sorted_tasks := tekton.trusted_task_records("oci://registry.local/trusty:1.0") with data.trusted_tasks as unsorted_trusted_task
	every index, ref in expected_refs_by_index {
		assertions.assert_equal(ref, sorted_tasks[index].ref)
	}
}

test_rule_data_merging if {
	assertions.assert_equal(tekton._trusted_tasks_data.foo, "baz") with data.trusted_tasks as {"foo": "baz"}

	assertions.assert_equal(tekton._trusted_tasks_data.foo, "bar") with data.trusted_tasks as {"foo": "baz"}
		with data.rule_data.trusted_tasks as {"foo": "bar"}
}

test_rule_data_trusted_task_rules_extraction if {
	# Test extraction from lib_rule_data("trusted_task_rules") (covers lines 158-172)
	# Test when lib_rule_data returns an object
	rule_data_rules := {
		"allow": {"tekton-catalog": [{"pattern": "oci://quay.io/konflux-ci/tekton-catalog/*"}]},
		"deny": {"deprecated": [{"pattern": "oci://quay.io/konflux-ci/tekton-catalog/task-buildah*"}]},
	}

	# Task matching allow from rule_data should be trusted
	allowed_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "quay.io/konflux-ci/tekton-catalog/task-something:0.4@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "task-something"},
		{"name": "kind", "value": "task"},
	]}}}
	tekton.is_trusted_task(allowed_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rule_data_rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Task matching deny from rule_data should not be trusted
	denied_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "quay.io/konflux-ci/tekton-catalog/task-buildah:0.3@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "task-buildah"},
		{"name": "kind", "value": "task"},
	]}}}

	# regal ignore:line-length
	not tekton.is_trusted_task(denied_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rule_data_rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Test when lib_rule_data returns [] (not an object) - covers default cases
	# When rule_data returns [], it's not an object, so defaults are used
	not tekton.is_trusted_task(allowed_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as []
		with data.rule_data.trusted_task_rules_enabled as true
}

test_data_errors if {
	tasks := {
		"not-an-array": 1,
		"empty-array": [],
		"missing-required-properties": [{}],
		"additional-properties": [{
			"effective_on": "2024-01-01T00:00:00Z",
			"expires_on": "2024-02-01T00:00:00Z",
			"ref": "abc",
			"spam": "maps",
		}],
		"bad-dates": [
			{"ref": "bad-effective-on", "effective_on": "not-a-date"},
			{"ref": "bad-effective-on", "effective_on": "2024-01-01T00:00:00Z", "expires_on": "not-a-date"},
		],
		# this is allowed
		"duplicated-entries": [
			# regal ignore:line-length
			{"ref": "sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700", "expires_on": "2099-01-01T00:00:00Z"},
			# regal ignore:line-length
			{"ref": "sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700", "expires_on": "2099-01-01T00:00:00Z"},
		],
	}

	expected := {
		{
			"message": "trusted_tasks data has unexpected format: not-an-array: Invalid type. Expected: array, given: integer",
			"severity": "failure",
		},
		{
			"message": "trusted_tasks data has unexpected format: empty-array: Array must have at least 1 items",
			"severity": "failure",
		},
		{
			"message": "trusted_tasks data has unexpected format: missing-required-properties.0: ref is required",
			"severity": "failure",
		},
		{
			# regal ignore:line-length
			"message": "trusted_tasks data has unexpected format: additional-properties.0: Additional property spam is not allowed",
			"severity": "warning",
		},
		{
			"message": `trusted_tasks.bad-dates[0].effective_on is not valid RFC3339 format: "not-a-date"`,
			"severity": "failure",
		},
		{
			"message": `trusted_tasks.bad-dates[1].expires_on is not valid RFC3339 format: "not-a-date"`,
			"severity": "failure",
		},
	}

	assertions.assert_equal(tekton.data_errors, expected) with data.trusted_tasks as tasks
}

test_task_expiry_warning_days_data if {
	assertions.assert_equal(tekton.data_errors, {{
		"message": "task_expiry_warning_days: Invalid type. Expected: integer, given: string",
		"severity": "failure",
	}}) with data.rule_data.task_expiry_warning_days as "14"

	assertions.assert_equal(tekton.data_errors, {{
		"message": `task_expiry_warning_days: Invalid type. Expected: integer, given: number`,
		"severity": "failure",
	}}) with data.rule_data.task_expiry_warning_days as 5.5

	assertions.assert_empty(tekton.data_errors) with data.rule_data.task_expiry_warning_days as 14
}

test_denying_pattern if {
	# Test that denying_pattern returns the pattern that denied a task
	trusted_task_rules := {
		"allow": {},
		"deny": {"deprecated": [{"pattern": "oci://quay.io/konflux-ci/tekton-catalog/task-buildah*"}]},
	}

	# Create a task that matches the deny rule
	denied_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "quay.io/konflux-ci/tekton-catalog/task-buildah:0.3@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "task-buildah"},
		{"name": "kind", "value": "task"},
	]}}}

	# Should return a list with the pattern that denied it
	# regal ignore:line-length
	patterns := tekton.denying_pattern(denied_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as trusted_task_rules
		with data.rule_data.trusted_task_rules_enabled as true
	assertions.assert_equal(["oci://quay.io/konflux-ci/tekton-catalog/task-buildah*"], patterns)

	# Task that doesn't match any deny rule should return empty list
	non_matching_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "registry.local/trusty:1.0@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "trusty"},
		{"name": "kind", "value": "task"},
	]}}}

	# regal ignore:line-length
	patterns_empty := tekton.denying_pattern(non_matching_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as trusted_task_rules
		with data.rule_data.trusted_task_rules_enabled as true
	assertions.assert_equal([], patterns_empty)
}

test_denying_pattern_multiple_rules if {
	# Test with multiple deny rules - should return one of the matching patterns
	multiple_deny_rules := {
		"allow": {},
		"deny": {
			"broad-deny": [{"pattern": "oci://quay.io/konflux-ci/*"}],
			"specific-deny": [{"pattern": "oci://quay.io/konflux-ci/tekton-catalog/task-buildah*"}],
		},
	}

	# Should match both patterns (both rules match this task)
	buildah_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "quay.io/konflux-ci/tekton-catalog/task-buildah:0.4@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "task-buildah"},
		{"name": "kind", "value": "task"},
	]}}}

	# regal ignore:line-length
	patterns_multi := tekton.denying_pattern(buildah_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as multiple_deny_rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Should contain both patterns (order may vary)
	assertions.assert_equal(2, count(patterns_multi))
	every pattern in patterns_multi {
		pattern in {
			"oci://quay.io/konflux-ci/*",
			"oci://quay.io/konflux-ci/tekton-catalog/task-buildah*",
		}
	}
}

test_denial_reason if {
	# Test denial_reason returns the correct reason for denied tasks
	trusted_task_rules := {
		"allow": {"tekton-catalog": [{"pattern": "oci://quay.io/konflux-ci/tekton-catalog/*"}]},
		"deny": {"deprecated": [{
			"pattern": "oci://quay.io/konflux-ci/tekton-catalog/task-buildah*",
			"message": "This version is deprecated",
		}]},
	}

	# Case 1: Matches a deny rule (even though it also matches allow)
	denied_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "quay.io/konflux-ci/tekton-catalog/task-buildah:0.3@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "task-buildah"},
		{"name": "kind", "value": "task"},
	]}}}

	# regal ignore:line-length
	reason_deny := tekton.denial_reason(denied_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as trusted_task_rules
		with data.rule_data.trusted_task_rules_enabled as true
	assertions.assert_equal("deny_rule", reason_deny.type)
	assertions.assert_equal(["oci://quay.io/konflux-ci/tekton-catalog/task-buildah*"], reason_deny.pattern)
	assertions.assert_equal(["This version is deprecated"], reason_deny.messages)

	# Case 2: Doesn't match any allow rule and isn't in legacy
	not_allowed_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "registry.local/untrusted:1.0@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "untrusted"},
		{"name": "kind", "value": "task"},
	]}}}

	# regal ignore:line-length
	reason_not_allowed := tekton.denial_reason(not_allowed_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as trusted_task_rules
		with data.rule_data.trusted_task_rules_enabled as true
	assertions.assert_equal("not_allowed", reason_not_allowed.type)
	assertions.assert_equal([], reason_not_allowed.pattern)
	assertions.assert_equal([], reason_not_allowed.messages)

	# Task that matches allow rule should return nothing (it's trusted)
	allowed_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "quay.io/konflux-ci/tekton-catalog/task-something:0.4@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "task-something"},
		{"name": "kind", "value": "task"},
	]}}}

	# regal ignore:line-length
	not tekton.denial_reason(allowed_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as trusted_task_rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Task in legacy trusted_tasks but doesn't match allow rules should return "not_allowed"
	# (denial_reason only works with trusted_task_rules, not legacy)
	# regal ignore:line-length
	reason_legacy := tekton.denial_reason(trusted_bundle_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as trusted_task_rules
		with data.rule_data.trusted_task_rules_enabled as true
		with data.trusted_tasks as trusted_tasks
	assertions.assert_equal("not_allowed", reason_legacy.type)
	assertions.assert_equal([], reason_legacy.pattern)
	assertions.assert_equal([], reason_legacy.messages)
}

test_denial_reason_no_allow_rules if {
	# If there are no allow rules, we fall back to legacy, so "not_allowed" shouldn't apply
	rules_no_allow := {
		"allow": {},
		"deny": {},
	}

	# Task not in legacy should return nothing (we fall back to legacy, which is empty, but denial_reason
	# only applies when allow rules exist)
	untrusted_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "registry.local/untrusted:1.0@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "untrusted"},
		{"name": "kind", "value": "task"},
	]}}}

	# regal ignore:line-length
	not tekton.denial_reason(untrusted_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rules_no_allow
		with data.rule_data.trusted_task_rules_enabled as true
}

test_trusted_task_rules_data_errors if {
	# When trusted_task_rules is not provided (defaults to []), validation should be skipped
	assertions.assert_empty(tekton.data_errors)

	# Valid empty object should pass
	assertions.assert_empty(tekton.data_errors) with data.rule_data.trusted_task_rules as {}

	# Valid trusted_task_rules should pass
	valid_rules := {
		"allow": {"tekton-catalog": [{"pattern": "oci://quay.io/konflux-ci/tekton-catalog/*"}]},
		"deny": {"deprecated": [{
			"pattern": "oci://quay.io/konflux-ci/tekton-catalog/task-buildah*",
			"effective_on": "2025-11-15T00:00:00Z",
			"message": "Deprecated",
		}]},
	}
	assertions.assert_empty(tekton.data_errors) with data.rule_data.trusted_task_rules as valid_rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Missing required fields - array entry without pattern
	invalid_rules := {"allow": {"bad-group": [{}]}}
	expected := {{
		# regal ignore:line-length
		"message": "trusted_task_rules data has unexpected format: allow.bad-group.0: pattern is required",
		"severity": "failure",
	}}
	assertions.assert_equal(tekton.data_errors, expected) with data.rule_data.trusted_task_rules as invalid_rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Invalid effective_on date format (both schema and parse validation fire)
	invalid_date_rules := {"allow": {"bad-date": [{
		"pattern": "oci://quay.io/konflux-ci/tekton-catalog/*",
		"effective_on": "not-a-date",
	}]}}
	expected_date := {
		{
			# regal ignore:line-length
			"message": "trusted_task_rules data has unexpected format: allow.bad-date.0.effective_on: Does not match format 'date-time'",
			"severity": "failure",
		},
		{
			# regal ignore:line-length
			"message": "trusted_task_rules.allow.bad-date[0].effective_on is not valid RFC3339 format: \"not-a-date\"",
			"severity": "failure",
		},
	}
	assertions.assert_equal(tekton.data_errors, expected_date) with data.rule_data.trusted_task_rules as invalid_date_rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Invalid structure - not an object
	assertions.assert_empty(tekton.data_errors) with data.rule_data.trusted_task_rules as [] # Empty list is skipped

	# Invalid allow/deny - not objects
	invalid_structure := {
		"allow": "not-an-object",
		"deny": {"valid-deny": [{"pattern": "oci://quay.io/konflux-ci/tekton-catalog/*"}]},
	}
	expected_structure := {{
		# regal ignore:line-length
		"message": "trusted_task_rules data has unexpected format: allow: Invalid type. Expected: object, given: string",
		"severity": "failure",
	}}
	assertions.assert_equal(tekton.data_errors, expected_structure) with data.rule_data.trusted_task_rules as invalid_structure
		with data.rule_data.trusted_task_rules_enabled as true

	unparseable_date_rules := {"deny": {"blocked": [{
		"pattern": "oci://quay.io/konflux-ci/tekton-catalog/*",
		"effective_on": "2025-13-01T00:00:00Z",
	}]}}
	expected_unparseable := {
		{
			# regal ignore:line-length
			"message": "trusted_task_rules data has unexpected format: deny.blocked.0.effective_on: Does not match format 'date-time'",
			"severity": "failure",
		},
		{
			# regal ignore:line-length
			"message": "trusted_task_rules.deny.blocked[0].effective_on is not valid RFC3339 format: \"2025-13-01T00:00:00Z\"",
			"severity": "failure",
		},
	}
	assertions.assert_equal(tekton.data_errors, expected_unparseable) with data.rule_data.trusted_task_rules as unparseable_date_rules
		with data.rule_data.trusted_task_rules_enabled as true
}

# Test denying_pattern with invalid task (covers else branch at line 337)
test_denying_pattern_invalid_task if {
	# Task with no valid ref - should return empty list
	invalid_task := {"spec": {}}

	# Any rules - doesn't matter since task has no valid ref
	rules := {
		"allow": {},
		"deny": {"blocked": [{"pattern": "oci://quay.io/*"}]},
	}

	# Should return empty list (else branch) since task_ref fails
	# regal ignore:line-length
	patterns := tekton.denying_pattern(invalid_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rules
		with data.rule_data.trusted_task_rules_enabled as true
	assertions.assert_equal([], patterns)
}

# Test that _denying_rules_info returns empty when no deny rules match
# This covers the else branch at line 384
test_denying_rules_info_empty if {
	# Rules with no deny rules
	rules_no_deny := {
		"allow": {"all": [{"pattern": "oci://quay.io/*"}]},
		"deny": {},
	}

	# Task that matches allow rule - denial_reason should be empty
	allowed_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "quay.io/konflux-ci/tekton-catalog/task-buildah:0.4@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "task-buildah"},
		{"name": "kind", "value": "task"},
	]}}}

	# denial_reason returns nothing for allowed tasks (internally calls _denying_rules_info which returns empty)
	not tekton.denial_reason(allowed_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rules_no_deny
		with data.rule_data.trusted_task_rules_enabled as true

	# denying_pattern should also return empty list (covers line 337)
	# regal ignore:line-length
	patterns := tekton.denying_pattern(allowed_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rules_no_deny
		with data.rule_data.trusted_task_rules_enabled as true
	assertions.assert_equal([], patterns)
}

# =============================================================================
# PATTERN MATCHING TESTS
# Tests that _pattern_matches correctly handles wildcard patterns, regex
# metacharacters (especially + in git+ prefixes), anchoring, and literal dots.
# =============================================================================

test_pattern_matches_git_resolved_tasks if {
	# git+ patterns must work — the + must be treated literally, not as a regex quantifier
	git_rules := {
		"allow": {"build-defs": [
			{"pattern": "git+https://github.com/konflux-ci/build-definitions.git//task/*"},
			{"pattern": "git+https://gitlab.cee.redhat.com/rhel-on-konflux/rpmbuild-pipeline.git//task/*"},
		]},
		"deny": {},
	}

	# Task resolved via git from github.com/konflux-ci/build-definitions
	github_git_task := {
		"metadata": {"labels": {"tekton.dev/task": "buildah"}},
		"spec": {"taskRef": {"resolver": "git", "params": [
			{"name": "revision", "value": "48df630394794f28142224295851a45eea5c63ae"},
			{"name": "pathInRepo", "value": "task/buildah/0.10/buildah.yaml"},
			{"name": "url", "value": "https://github.com/konflux-ci/build-definitions.git"},
		]}},
	}

	# regal ignore:line-length
	tekton.is_trusted_task(github_git_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as git_rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Task resolved via git from gitlab.cee.redhat.com rpmbuild
	gitlab_git_task := {
		"metadata": {"labels": {"tekton.dev/task": "rpmbuild"}},
		"spec": {"taskRef": {"resolver": "git", "params": [
			{"name": "revision", "value": "48df630394794f28142224295851a45eea5c63ae"},
			{"name": "pathInRepo", "value": "task/rpmbuild.yaml"},
			{"name": "url", "value": "https://gitlab.cee.redhat.com/rhel-on-konflux/rpmbuild-pipeline"},
		]}},
	}

	# regal ignore:line-length
	tekton.is_trusted_task(gitlab_git_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as git_rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Task from a different repo should NOT be trusted
	untrusted_git_task_other := {
		"metadata": {"labels": {"tekton.dev/task": "evil"}},
		"spec": {"taskRef": {"resolver": "git", "params": [
			{"name": "revision", "value": "48df630394794f28142224295851a45eea5c63ae"},
			{"name": "pathInRepo", "value": "task/evil.yaml"},
			{"name": "url", "value": "https://github.com/evil-org/evil-repo.git"},
		]}},
	}

	# regal ignore:line-length
	not tekton.is_trusted_task(untrusted_git_task_other, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as git_rules
		with data.rule_data.trusted_task_rules_enabled as true
}

test_pattern_matches_git_deny_rules if {
	# Deny rules with git+ patterns should also work
	git_deny_rules := {
		"allow": {"build-defs": [{"pattern": "git+https://github.com/konflux-ci/build-definitions.git//task/*"}]},
		"deny": {"deprecated-git-tasks": [{"pattern": "git+https://github.com/konflux-ci/build-definitions.git//task/buildah-rhtap/*"}]},
	}

	# Allowed git task
	allowed_git := {
		"metadata": {"labels": {"tekton.dev/task": "buildah"}},
		"spec": {"taskRef": {"resolver": "git", "params": [
			{"name": "revision", "value": "48df630394794f28142224295851a45eea5c63ae"},
			{"name": "pathInRepo", "value": "task/buildah/0.10/buildah.yaml"},
			{"name": "url", "value": "https://github.com/konflux-ci/build-definitions.git"},
		]}},
	}

	# regal ignore:line-length
	tekton.is_trusted_task(allowed_git, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as git_deny_rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Denied git task (matches deny pattern)
	denied_git := {
		"metadata": {"labels": {"tekton.dev/task": "buildah-rhtap"}},
		"spec": {"taskRef": {"resolver": "git", "params": [
			{"name": "revision", "value": "48df630394794f28142224295851a45eea5c63ae"},
			{"name": "pathInRepo", "value": "task/buildah-rhtap/0.1/buildah-rhtap.yaml"},
			{"name": "url", "value": "https://github.com/konflux-ci/build-definitions.git"},
		]}},
	}

	# regal ignore:line-length
	not tekton.is_trusted_task(denied_git, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as git_deny_rules
		with data.rule_data.trusted_task_rules_enabled as true
}

test_pattern_matches_dots_are_literal if {
	# Dots in patterns must match literal dots, not any character
	dot_rules := {
		"allow": {"quay": [{"pattern": "oci://quay.io/konflux-ci/*"}]},
		"deny": {},
	}

	# Task from quay.io — should be trusted
	quay_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "quay.io/konflux-ci/tekton-catalog/task-foo:0.1@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "task-foo"},
		{"name": "kind", "value": "task"},
	]}}}

	# regal ignore:line-length
	tekton.is_trusted_task(quay_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as dot_rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Task from quayXio (dot replaced with X) — must NOT be trusted
	spoofed_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "quayXio/konflux-ci/tekton-catalog/task-foo:0.1@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "task-foo"},
		{"name": "kind", "value": "task"},
	]}}}

	# regal ignore:line-length
	not tekton.is_trusted_task(spoofed_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as dot_rules
		with data.rule_data.trusted_task_rules_enabled as true
}

test_pattern_matches_anchored if {
	# Patterns must not match as substrings — the full key must match
	anchored_rules := {
		"allow": {"quay": [{"pattern": "oci://quay.io/konflux-ci/*"}]},
		"deny": {},
	}

	# Task with a prefix before the matching portion — must NOT be trusted
	prefix_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "evil.io/quay.io/konflux-ci/tekton-catalog/task-foo:0.1@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "task-foo"},
		{"name": "kind", "value": "task"},
	]}}}

	# regal ignore:line-length
	not tekton.is_trusted_task(prefix_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as anchored_rules
		with data.rule_data.trusted_task_rules_enabled as true
}

test_pattern_matches_mixed_oci_and_git if {
	# Both OCI and git patterns can coexist in the same allow list
	mixed_rules := {
		"allow": {"all-tasks": [
			{"pattern": "oci://quay.io/konflux-ci/tekton-catalog/task-*"},
			{"pattern": "git+https://github.com/konflux-ci/build-definitions.git//task/*"},
		]},
		"deny": {},
	}

	# OCI task — trusted
	oci_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "quay.io/konflux-ci/tekton-catalog/task-buildah:0.10@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "task-buildah"},
		{"name": "kind", "value": "task"},
	]}}}

	# regal ignore:line-length
	tekton.is_trusted_task(oci_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as mixed_rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Git task — trusted
	git_task := {
		"metadata": {"labels": {"tekton.dev/task": "buildah"}},
		"spec": {"taskRef": {"resolver": "git", "params": [
			{"name": "revision", "value": "48df630394794f28142224295851a45eea5c63ae"},
			{"name": "pathInRepo", "value": "task/buildah/0.10/buildah.yaml"},
			{"name": "url", "value": "https://github.com/konflux-ci/build-definitions.git"},
		]}},
	}

	# regal ignore:line-length
	tekton.is_trusted_task(git_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as mixed_rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Neither OCI nor git from a trusted source — not trusted
	untrusted_oci := {"spec": {"taskRef": {"resolver": "bundles", "params": [
		# regal ignore:line-length
		{"name": "bundle", "value": "evil.io/task-buildah:0.10@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{"name": "name", "value": "task-buildah"},
		{"name": "kind", "value": "task"},
	]}}}

	# regal ignore:line-length
	not tekton.is_trusted_task(untrusted_oci, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as mixed_rules
		with data.rule_data.trusted_task_rules_enabled as true
}

trusted_bundle_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
	# regal ignore:line-length
	{"name": "bundle", "value": "registry.local/trusty:1.0@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
	{"name": "name", "value": "trusty"},
	{"name": "kind", "value": "task"},
]}}}

newest_trusted_bundle_task := trusted_bundle_task

same_date_trusted_bundle_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
	# regal ignore:line-length
	{"name": "bundle", "value": "registry.local/trusty:1.0@sha256:5a4eda7e00000000000000000000000000000000000000000000000005a4eda7e"},
	{"name": "name", "value": "trusty"},
	{"name": "kind", "value": "task"},
]}}}

outdated_trusted_bundle_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
	# regal ignore:line-length
	{"name": "bundle", "value": "registry.local/trusty:1.0@sha256:007da7edd19e57000000000000000000000000000000000000007da7edd19e57"},
	{"name": "name", "value": "trusty"},
	{"name": "kind", "value": "task"},
]}}}

expired_trusted_bundle_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
	# regal ignore:line-length
	{"name": "bundle", "value": "registry.local/trusty:1.0@sha256:e001edd19e5700000000000000000000000000000000000000e001edd19e57"},
	{"name": "name", "value": "trusty"},
	{"name": "kind", "value": "task"},
]}}}

unpinned_bundle_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
	{"name": "bundle", "value": "registry.local/trusty:1.0"},
	{"name": "name", "value": "crook"},
	{"name": "kind", "value": "task"},
]}}}

untrusted_bundle_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
	# regal ignore:line-length
	{"name": "bundle", "value": "registry.local/crook:1.0@sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
	{"name": "name", "value": "crook"},
	{"name": "kind", "value": "task"},
]}}}

trusted_git_task := {
	"metadata": {"labels": {"tekton.dev/task": "honest-abe"}},
	"spec": {"taskRef": {"resolver": "git", "params": [
		{"name": "revision", "value": "48df630394794f28142224295851a45eea5c63ae"},
		{"name": "pathInRepo", "value": "tasks/honest-abe.yaml"},
		{"name": "url", "value": "git.local/repo.git"},
	]}},
}

newest_trusted_git_task := trusted_git_task

outdated_trusted_git_task := {
	"metadata": {"labels": {"tekton.dev/task": "honest-abe"}},
	"spec": {"taskRef": {"resolver": "git", "params": [
		{"name": "revision", "value": "37ef630394794f28142224295851a45eea5c63ae"},
		{"name": "pathInRepo", "value": "tasks/honest-abe.yaml"},
		{"name": "url", "value": "git.local/repo.git"},
	]}},
}

expired_trusted_git_task := {
	"metadata": {"labels": {"tekton.dev/task": "honest-abe"}},
	"spec": {"taskRef": {"resolver": "git", "params": [
		{"name": "revision", "value": "26ef630394794f28142224295851a45eea5c63ae"},
		{"name": "pathInRepo", "value": "tasks/honest-abe.yaml"},
		{"name": "url", "value": "git.local/repo.git"},
	]}},
}

unpinned_git_task := {
	"metadata": {"labels": {"tekton.dev/task": "honest-abe"}},
	"spec": {"taskRef": {"resolver": "git", "params": [
		{"name": "revision", "value": "main"},
		{"name": "pathInRepo", "value": "tasks/honest-abe.yaml"},
		{"name": "url", "value": "git.local/repo.git"},
	]}},
}

untrusted_git_task := {
	"metadata": {"labels": {"tekton.dev/task": "lawless"}},
	"spec": {"taskRef": {"resolver": "git", "params": [
		{"name": "revision", "value": "37ef630394794f28142224295851a45eea5c63ae"},
		{"name": "pathInRepo", "value": "tasks/lawless.yaml"},
		{"name": "url", "value": "git.local/repo.git"},
	]}},
}

# =============================================================================
# SIGNATURE VERIFICATION TESTS
# =============================================================================

# Test: Allow rule without signing_identity works as before (backward compat)
test_allow_rule_without_signing_identity if {
	rules := {"allow": {"test-group": [{"pattern": "oci://registry.local/trusty*"}]}}

	tekton.is_trusted_task(trusted_bundle_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rules
		with data.rule_data.trusted_task_rules_enabled as true
}

# Test: A present but invalid signing_identity must not bypass signature verification
# through the pattern-only pass-through branch.
test_allow_rule_with_false_signing_identity_not_trusted if {
	rules := {"allow": {"signed-catalog": [{
		"pattern": "oci://registry.local/trusty*",
		"signing_identity": false,
	}]}}

	not tekton.is_trusted_task(trusted_bundle_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rules
		with data.rule_data.trusted_task_rules_enabled as true
}

# Test: Allow rule with signing_identity passes when signature is valid
test_allow_rule_with_valid_signature if {
	rules := {"allow": {"signed-catalog": [{
		"pattern": "oci://registry.local/trusty*",
		"signing_identity": {
			"certificate_identity_regexp": "https://tekton.dev/chains/.*",
			"certificate_oidc_issuer": "https://accounts.google.com",
			"rekor_url": "https://rekor.sigstore.dev",
		},
	}]}}

	tekton.is_trusted_task(trusted_bundle_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rules
		with data.rule_data.trusted_task_rules_enabled as true
		with ec.sigstore.verify_image as _mock_verify_image_success
}

# Test: Allow rule with signing_identity fails when signature is invalid
test_allow_rule_with_invalid_signature if {
	rules := {"allow": {"signed-catalog": [{
		"pattern": "oci://registry.local/trusty*",
		"signing_identity": {
			"certificate_identity_regexp": "https://tekton.dev/chains/.*",
			"certificate_oidc_issuer": "https://accounts.google.com",
			"rekor_url": "https://rekor.sigstore.dev",
		},
	}]}}

	not tekton.is_trusted_task(trusted_bundle_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rules
		with data.rule_data.trusted_task_rules_enabled as true
		with ec.sigstore.verify_image as _mock_verify_image_failure
}

# Test: Multiple allow rules - task passes if any rule's pattern+signature match
test_multiple_allow_rules_different_sig_configs if {
	rules := {"allow": {
		"signed-catalog": [{
			"pattern": "oci://registry.local/trusty*",
			"signing_identity": {
				"certificate_identity_regexp": "https://tekton.dev/chains/.*",
				"certificate_oidc_issuer": "https://accounts.google.com",
			},
		}],
		"unsigned-catalog": [{"pattern": "oci://registry.local/trusty*"}],
	}}

	# Passes because the unsigned-catalog rule has no sig verification requirement
	tekton.is_trusted_task(trusted_bundle_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rules
		with data.rule_data.trusted_task_rules_enabled as true
		with ec.sigstore.verify_image as _mock_verify_image_failure
}

# Test: Git-resolved tasks are exempt from signature verification
test_git_tasks_exempt_from_signing_identity if {
	rules := {"allow": {"signed-catalog": [{
		"pattern": "git\\+git\\.local/repo\\.git//*",
		"signing_identity": {
			"certificate_identity_regexp": "https://tekton.dev/chains/.*",
			"certificate_oidc_issuer": "https://accounts.google.com",
			"rekor_url": "https://rekor.sigstore.dev",
		},
	}]}}

	# Git task should pass even though ec.sigstore.verify_image would fail,
	# because git tasks are exempt from signature verification
	tekton.is_trusted_task(trusted_git_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rules
		with data.rule_data.trusted_task_rules_enabled as true
		with ec.sigstore.verify_image as _mock_verify_image_failure
}

# Test: denial_reason returns signing_identity_verification_failed when pattern matches but sig fails
test_denial_reason_signing_identity_verification_failed if {
	rules := {"allow": {"signed-catalog": [{
		"pattern": "oci://registry.local/trusty*",
		"signing_identity": {
			"certificate_identity_regexp": "https://tekton.dev/chains/.*",
			"certificate_oidc_issuer": "https://accounts.google.com",
			"rekor_url": "https://rekor.sigstore.dev",
		},
	}]}}

	reason := tekton.denial_reason(trusted_bundle_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rules
		with data.rule_data.trusted_task_rules_enabled as true
		with ec.sigstore.verify_image as _mock_verify_image_failure

	assertions.assert_equal("signing_identity_verification_failed", reason.type)
	assertions.assert_equal([], reason.pattern)
	assertions.assert_equal(1, count(reason.messages))
	contains(reason.messages[0], "failed signature verification")
}

# Test: Schema validation accepts valid signing_identity on allow rules
test_schema_accepts_signing_identity if {
	rules := {"allow": {"signed-catalog": [{
		"pattern": "oci://registry.local/trusty*",
		"signing_identity": {
			"certificate_identity_regexp": "https://tekton.dev/chains/.*",
			"certificate_oidc_issuer": "https://accounts.google.com",
			"rekor_url": "https://rekor.sigstore.dev",
		},
	}]}}

	# No data errors should be produced for valid signing_identity
	assertions.assert_empty(tekton.data_errors) with data.rule_data.trusted_task_rules as rules
}

# Test: Schema validation rejects empty signing_identity (would be silently permissive).
# Asserts the specific data_error path/severity so the sigstore.validate wiring and
# message formatting (allow-only iteration, group+index) are covered, not just count.
test_schema_rejects_empty_signing_identity if {
	rules := {"allow": {"signed-catalog": [{
		"pattern": "oci://registry.local/trusty*",
		"signing_identity": {},
	}]}}

	errors := tekton.data_errors with data.rule_data.trusted_task_rules as rules
	some e in errors
	startswith(e.message, "trusted_task_rules.allow.signed-catalog[0].signing_identity ")
	assertions.assert_equal("failure", e.severity)
}

# Test: Schema validation rejects signing_identity with only non-identity fields
test_schema_rejects_signing_identity_without_identity if {
	rules := {"allow": {"signed-catalog": [{
		"pattern": "oci://registry.local/trusty*",
		"signing_identity": {"ignore_rekor": true},
	}]}}

	errors := tekton.data_errors with data.rule_data.trusted_task_rules as rules
	some e in errors
	startswith(e.message, "trusted_task_rules.allow.signed-catalog[0].signing_identity ")
	assertions.assert_equal("failure", e.severity)
}

# Test: a signing_identity that omits ignore_rekor still has it supplied to the verifier.
# ec.sigstore.verify_image requires ignore_rekor to be present (a required static property),
# so the policy must default it even when the rule leaves it out.
test_signing_identity_omitting_ignore_rekor_supplies_default if {
	rules := {"allow": {"signed-catalog": [{
		"pattern": "oci://registry.local/trusty*",
		"signing_identity": {
			"certificate_identity_regexp": "https://tekton.dev/chains/.*",
			"certificate_oidc_issuer": "https://accounts.google.com",
			"rekor_url": "https://rekor.sigstore.dev",
		},
	}]}}

	tekton.is_trusted_task(trusted_bundle_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rules
		with data.rule_data.trusted_task_rules_enabled as true
		with ec.sigstore.verify_image as _mock_verify_requires_ignore_rekor
}

# Test: a verifier result reporting failure with no error messages must not be treated as
# verified. Guards against gating on an empty errors list instead of the success flag.
test_signing_identity_failure_without_error_messages if {
	rules := {"allow": {"signed-catalog": [{
		"pattern": "oci://registry.local/trusty*",
		"signing_identity": {
			"certificate_identity_regexp": "https://tekton.dev/chains/.*",
			"certificate_oidc_issuer": "https://accounts.google.com",
			"rekor_url": "https://rekor.sigstore.dev",
		},
	}]}}

	not tekton.is_trusted_task(trusted_bundle_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rules
		with data.rule_data.trusted_task_rules_enabled as true
		with ec.sigstore.verify_image as _mock_verify_image_failure_no_errors
}

# Test: a verifier result reporting success=true but a non-empty errors list must not be
# treated as verified. Exercises the belt-and-suspenders errors-list check alongside success.
test_signing_identity_success_with_error_messages if {
	rules := {"allow": {"signed-catalog": [{
		"pattern": "oci://registry.local/trusty*",
		"signing_identity": {
			"certificate_identity_regexp": "https://tekton.dev/chains/.*",
			"certificate_oidc_issuer": "https://accounts.google.com",
			"rekor_url": "https://rekor.sigstore.dev",
		},
	}]}}

	not tekton.is_trusted_task(trusted_bundle_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rules
		with data.rule_data.trusted_task_rules_enabled as true
		with ec.sigstore.verify_image as _mock_verify_image_success_with_errors
}

# Test: a tag-only (unpinned) bundle cannot satisfy a signing_identity, even when the verifier
# would succeed — a signature can only be verified against a digest-pinned bundle.
test_signing_identity_requires_pinned_bundle if {
	rules := {"allow": {"signed-catalog": [{
		"pattern": "oci://registry.local/trusty*",
		"signing_identity": {
			"certificate_identity_regexp": "https://tekton.dev/chains/.*",
			"certificate_oidc_issuer": "https://accounts.google.com",
			"rekor_url": "https://rekor.sigstore.dev",
		},
	}]}}

	not tekton.is_trusted_task(_unpinned_bundle_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rules
		with data.rule_data.trusted_task_rules_enabled as true
		with ec.sigstore.verify_image as _mock_verify_image_success
}

# A bundle task referenced by tag only (no digest), i.e. not pinned.
_unpinned_bundle_task := {"spec": {"taskRef": {"resolver": "bundles", "params": [
	{"name": "bundle", "value": "registry.local/trusty:1.0"},
	{"name": "name", "value": "trusty"},
	{"name": "kind", "value": "task"},
]}}}

# Mock helpers for signature verification tests
_mock_verify_image_success(_, _) := {"success": true, "errors": []}

_mock_verify_image_failure(_, _) := {"success": false, "errors": ["signature verification failed"]}

# Failure result with an empty errors list, to verify the gate relies on the success flag.
_mock_verify_image_failure_no_errors(_, _) := {"success": false, "errors": []}

# Success flag set true but with a non-empty errors list, to verify the belt-and-suspenders
# errors-list check still rejects the bundle.
_mock_verify_image_success_with_errors(_, _) := {"success": true, "errors": ["unexpected error"]}

# Mirrors ec-cli's requirement that opts always include ignore_rekor (a required static
# property); reports an error (treated as a verification failure) when the key is absent
# from the opts the policy passes. Written branch-free (the error list is always built, then
# sliced to length 0 or 1) so coverage stays complete whichever outcome the test exercises.
_mock_verify_requires_ignore_rekor(_, opts) := {"success": count(errs) == 0, "errors": errs} if {
	has_ignore_rekor := count(opts) - count(object.remove(opts, {"ignore_rekor"}))
	errs := array.slice(["ignore_rekor missing from opts"], 0, 1 - has_ignore_rekor)
}

# =============================================================================
# BEGIN LEGACY TEST DATA (trusted_tasks)
# DELETE THIS SECTION when removing legacy support.
# =============================================================================

trusted_tasks := {
	"oci://registry.local/trusty:1.0": [
		{"ref": "sha256:d19e5700000000000000000000000000000000000000000000000000d19e5700"},
		{
			"ref": "sha256:5a4eda7e00000000000000000000000000000000000000000000000005a4eda7e",
			"expires_on": "2099-01-01T00:00:00Z",
		},
		{
			"ref": "sha256:007da7edd19e57000000000000000000000000000000000000007da7edd19e57",
			"expires_on": "2099-01-01T00:00:00Z",
		},
		{
			"ref": "sha256:e001edd19e5700000000000000000000000000000000000000e001edd19e57",
			"expires_on": "2024-01-01T00:00:00Z",
		},
	],
	"git+git.local/repo.git//tasks/honest-abe.yaml": [
		{"ref": "48df630394794f28142224295851a45eea5c63ae"},
		{
			"ref": "37ef630394794f28142224295851a45eea5c63ae",
			"expires_on": "2099-01-01T00:00:00Z",
		},
		{
			"ref": "26ef630394794f28142224295851a45eea5c63ae",
			"expires_on": "2024-01-01T00:00:00Z",
		},
	],
}

unsorted_trusted_task := {"oci://registry.local/trusty:1.0": [
	{
		"ref": "sha256:d19e5710000000000000000000000000000000000000000000000000d19e5710",
		"expires_on": "2100-01-01T00:00:00Z",
	},
	{
		"ref": "sha256:d19e5720000000000000000000000000000000000000000000000000d19e5720",
		"expires_on": "2075-01-01T00:00:00Z",
	},
	{"ref": "sha256:1a7e5700000000000000000000000000000000000000000000000000001a7e57"},
	{
		"ref": "sha256:01de5700000000000000000000000000000000000000000000000000001de570",
		"expires_on": "2050-01-01T00:00:00Z",
	},
	{
		"ref": "sha256:e001ed00000000000000000000000000000000000000000000000000e001ed00",
		"expires_on": "2000-01-01T00:00:00Z",
	},
	{
		"ref": "sha256:bad0da7e0000000000000000000000000000000000000000000000bad0da7e",
		"expires_on": "bad-data",
	},
]}

test_version_satisfies_all_rule_constraints if {
	# No version constraints in rule - should always pass
	tekton._version_satisfies_all_rule_constraints({"bundle": "example.com/task:1.2.3"}, {}, _empty_bundle_manifests)

	# Has version constraints and valid semver
	manifests_1_2_3 := _mock_bundle_manifests("example.com/task:1.0", "1.2.3")

	# regal ignore:line-length
	tekton._version_satisfies_all_rule_constraints({"bundle": "example.com/task:1.0"}, {"versions": [">=1.1", "<3"]}, manifests_1_2_3)
	manifests_1_1_0 := _mock_bundle_manifests("example.com/task:1.0", "1.1.0")

	# regal ignore:line-length
	tekton._version_satisfies_all_rule_constraints({"bundle": "example.com/task:1.0"}, {"versions": [">=1.1", "<3"]}, manifests_1_1_0)
	manifests_1_1_1 := _mock_bundle_manifests("example.com/task:1.0", "v1.1.1")

	# regal ignore:line-length
	tekton._version_satisfies_all_rule_constraints({"bundle": "example.com/task:1.0"}, {"versions": [">1.1", "<3"]}, manifests_1_1_1)
	manifests_3_0_0 := _mock_bundle_manifests("example.com/task:1.0", "v3.0.0")

	# regal ignore:line-length
	tekton._version_satisfies_all_rule_constraints({"bundle": "example.com/task:1.0"}, {"versions": [">1.1", "<=3"]}, manifests_3_0_0)

	# Version doesn't match all the constraints
	manifests_1_5_0 := _mock_bundle_manifests("example.com/task:1.0", "v1.5.0")

	# regal ignore:line-length
	not tekton._version_satisfies_all_rule_constraints({"bundle": "example.com/task:1.0"}, {"versions": [">=2"]}, manifests_1_5_0)
	manifests_v1_1_0 := _mock_bundle_manifests("example.com/task:1.0", "v1.1.0")

	# regal ignore:line-length
	not tekton._version_satisfies_all_rule_constraints({"bundle": "example.com/task:1.0"}, {"versions": [">1.1", "<3"]}, manifests_v1_1_0)
	manifests_v3_0_0 := _mock_bundle_manifests("example.com/task:1.0", "v3.0.0")

	# regal ignore:line-length
	not tekton._version_satisfies_all_rule_constraints({"bundle": "example.com/task:1.0"}, {"versions": [">1.1", "<3"]}, manifests_v3_0_0)

	# regal ignore:line-length
	not tekton._version_satisfies_all_rule_constraints({"bundle": "example.com/task:1.0"}, {"versions": ["<2", ">=1.5.1"]}, manifests_1_5_0)

	# Invalid inputs - should fail
	manifests_empty := {"example.com/task:1.0": {"annotations": {}}}

	# regal ignore:line-length
	not tekton._version_satisfies_all_rule_constraints({"bundle": "example.com/task:1.0"}, {"versions": [">=2"]}, manifests_empty)
	manifests_invalid := _mock_bundle_manifests("example.com/task:1.0", "invalid")

	# regal ignore:line-length
	not tekton._version_satisfies_all_rule_constraints({"bundle": "example.com/task:1.0"}, {"versions": [">=2"]}, manifests_invalid)
}

test_version_satisfies_any_rule_constraints if {
	# No version constraints in rule - should always pass
	# regal ignore:line-length
	tekton._version_satisfies_any_rule_constraints({"bundle": "example.com/task:1.2.3"}, {}, _empty_bundle_manifests)

	# Has version constraints and valid semver
	manifests_v1_2_3 := _mock_bundle_manifests("example.com/task:1.0", "v1.2.3")

	# regal ignore:line-length
	tekton._version_satisfies_any_rule_constraints({"bundle": "example.com/task:1.0"}, {"versions": [">=1.1", "<3"]}, manifests_v1_2_3)
	manifests_v1_1_0 := _mock_bundle_manifests("example.com/task:1.0", "v1.1.0")

	# regal ignore:line-length
	tekton._version_satisfies_any_rule_constraints({"bundle": "example.com/task:1.0"}, {"versions": [">=1.1", "<3"]}, manifests_v1_1_0)
	manifests_v1_1_1 := _mock_bundle_manifests("example.com/task:1.0", "v1.1.1")

	# regal ignore:line-length
	tekton._version_satisfies_any_rule_constraints({"bundle": "example.com/task:1.0"}, {"versions": [">1.1", "<3"]}, manifests_v1_1_1)
	manifests_v3_0_0 := _mock_bundle_manifests("example.com/task:1.0", "v3.0.0")

	# regal ignore:line-length
	tekton._version_satisfies_any_rule_constraints({"bundle": "example.com/task:1.0"}, {"versions": [">1.1", "<=3"]}, manifests_v3_0_0)

	# Version doesn't match all the constraints, but still passes
	# regal ignore:line-length
	tekton._version_satisfies_any_rule_constraints({"bundle": "example.com/task:1.0"}, {"versions": [">1.1", "<3"]}, manifests_v1_1_0)

	# regal ignore:line-length
	tekton._version_satisfies_any_rule_constraints({"bundle": "example.com/task:1.0"}, {"versions": [">1.1", "<3"]}, manifests_v3_0_0)

	# Version doesn't match any constraint
	manifests_v1_5_0 := _mock_bundle_manifests("example.com/task:1.0", "v1.5.0")

	# regal ignore:line-length
	not tekton._version_satisfies_all_rule_constraints({"bundle": "example.com/task:1.0"}, {"versions": [">=2"]}, manifests_v1_5_0)

	# regal ignore:line-length
	not tekton._version_satisfies_any_rule_constraints({"bundle": "example.com/task:1.0"}, {"versions": ["<1", ">=1.5.1"]}, manifests_v1_5_0)

	# Missing or invalid version annotation - should return true (deny by default for security)
	manifests_empty := {"example.com/task:1.0": {"annotations": {}}}

	# regal ignore:line-length
	tekton._version_satisfies_any_rule_constraints({"bundle": "example.com/task:1.0"}, {"versions": [">=2"]}, manifests_empty)
	manifests_invalid := _mock_bundle_manifests("example.com/task:1.0", "invalid")

	# regal ignore:line-length
	tekton._version_satisfies_any_rule_constraints({"bundle": "example.com/task:1.0"}, {"versions": [">=2"]}, manifests_invalid)

	# regal ignore:line-length
	not tekton._version_satisfies_any_rule_constraints({"bundle": "example.com/task:1.0"}, {"versions": ["<1", ">=1.5.1"]}, manifests_v1_5_0)
}

test_get_git_path_version if {
	assertions.assert_equal("0.3", tekton._get_git_path_version({"pathInRepo": "task/buildah/0.3/buildah.yaml"}))
	assertions.assert_equal("0.1", tekton._get_git_path_version({"pathInRepo": "task/git-clone/0.1/git-clone.yaml"}))
	assertions.assert_equal("v2.1.0", tekton._get_git_path_version({"pathInRepo": "task/build/v2.1.0/build.yaml"}))
	assertions.assert_equal("1", tekton._get_git_path_version({"pathInRepo": "stepaction/eaas/1/eaas.yaml"}))

	not tekton._get_git_path_version({"pathInRepo": ""})
	not tekton._get_git_path_version({"pathInRepo": "short/path"})
	not tekton._get_git_path_version({"pathInRepo": "task/buildah/latest/buildah.yaml"})
	not tekton._get_git_path_version({})
	not tekton._get_git_path_version({"pathInRepo": "task/buildah/0.3"})
	not tekton._get_git_path_version({"pathInRepo": "task/buildah/1.2.3.4/buildah.yaml"})
	not tekton._get_git_path_version({"pathInRepo": "docs/examples/1/task.yaml"})
}

test_git_task_version_constraints_allow if {
	rules := {
		"allow": {"catalog": [{
			"pattern": "git+https://github.com/konflux-ci/build-definitions.git//*",
			"versions": [">=0.2", "<1"],
		}]},
		"deny": {},
	}

	# Git task with version 0.3 satisfies >=0.2 AND <1 → allowed
	allowed_task := _mock_git_task(
		"https://github.com/konflux-ci/build-definitions",
		"task/buildah/0.3/buildah.yaml",
		"abc123def456abc123def456abc123def456abc1",
	)
	tekton.is_trusted_task(allowed_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Git task with version 1.5 does NOT satisfy <1 → not allowed
	rejected_task := _mock_git_task(
		"https://github.com/konflux-ci/build-definitions",
		"task/buildah/1.5/buildah.yaml",
		"abc123def456abc123def456abc123def456abc1",
	)
	not tekton.is_trusted_task(rejected_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Git task with version 0.1 does NOT satisfy >=0.2 → not allowed
	too_old_task := _mock_git_task(
		"https://github.com/konflux-ci/build-definitions",
		"task/buildah/0.1/buildah.yaml",
		"abc123def456abc123def456abc123def456abc1",
	)
	not tekton.is_trusted_task(too_old_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rules
		with data.rule_data.trusted_task_rules_enabled as true
}

test_git_task_version_constraints_deny if {
	rules := {
		"allow": {"catalog": [{"pattern": "git+https://github.com/konflux-ci/build-definitions.git//*"}]},
		"deny": {"deprecated": [{
			"pattern": "git+https://github.com/konflux-ci/build-definitions.git//task/buildah/*",
			"versions": ["<0.3"],
		}]},
	}

	# Version 0.2 satisfies deny constraint <0.3 → denied
	denied_task := _mock_git_task(
		"https://github.com/konflux-ci/build-definitions",
		"task/buildah/0.2/buildah.yaml",
		"abc123def456abc123def456abc123def456abc1",
	)
	not tekton.is_trusted_task(denied_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Version 0.3 does NOT satisfy deny constraint <0.3 → allowed
	allowed_task := _mock_git_task(
		"https://github.com/konflux-ci/build-definitions",
		"task/buildah/0.3/buildah.yaml",
		"abc123def456abc123def456abc123def456abc1",
	)
	tekton.is_trusted_task(allowed_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rules
		with data.rule_data.trusted_task_rules_enabled as true
}

test_git_task_no_version_in_path if {
	rules := {
		"allow": {"catalog": [{
			"pattern": "git+https://github.com/konflux-ci/build-definitions.git//*",
			"versions": [">=0.2"],
		}]},
		"deny": {},
	}

	# Path without version component → version not found → fail-closed (not allowed)
	no_version_task := _mock_git_task(
		"https://github.com/konflux-ci/build-definitions",
		"tasks/buildah.yaml",
		"abc123def456abc123def456abc123def456abc1",
	)
	not tekton.is_trusted_task(no_version_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rules
		with data.rule_data.trusted_task_rules_enabled as true

	# Deny rule with version + no version in path → denied (fail-closed)
	deny_rules := {
		"allow": {"catalog": [{"pattern": "git+https://github.com/konflux-ci/build-definitions.git//*"}]},
		"deny": {"deprecated": [{
			"pattern": "git+https://github.com/konflux-ci/build-definitions.git//tasks/*",
			"versions": ["<0.3"],
		}]},
	}
	not tekton.is_trusted_task(no_version_task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as deny_rules
		with data.rule_data.trusted_task_rules_enabled as true
}

test_git_task_without_version_constraints if {
	rules := {
		"allow": {"catalog": [{"pattern": "git+https://github.com/konflux-ci/build-definitions.git//*"}]},
		"deny": {},
	}

	# No version constraints in rule → allowed regardless of path version
	task := _mock_git_task(
		"https://github.com/konflux-ci/build-definitions",
		"task/buildah/0.3/buildah.yaml",
		"abc123def456abc123def456abc123def456abc1",
	)
	tekton.is_trusted_task(task, _empty_bundle_manifests) with data.rule_data.trusted_task_rules as rules
		with data.rule_data.trusted_task_rules_enabled as true
}

_mock_git_task(url, path, revision) := {
	"metadata": {"labels": {"tekton.dev/task": "test-task"}},
	"spec": {"taskRef": {"resolver": "git", "params": [
		{"name": "url", "value": url},
		{"name": "pathInRepo", "value": path},
		{"name": "revision", "value": revision},
	]}},
}

test_normalize_version if {
	# Trim operators
	assertions.assert_equal("1.2.3", tekton._normalize_version(">=1.2.3"))
	assertions.assert_equal("1.2.3", tekton._normalize_version("<=1.2.3"))
	assertions.assert_equal("1.2.3", tekton._normalize_version(">1.2.3"))
	assertions.assert_equal("1.2.3", tekton._normalize_version("<1.2.3"))

	# Trim operators and 'v' prefix
	assertions.assert_equal("1.2.3", tekton._normalize_version(">=v1.2.3"))
	assertions.assert_equal("1.2.3", tekton._normalize_version("<=v1.2.3"))
	assertions.assert_equal("1.2.3", tekton._normalize_version(">v1.2.3"))
	assertions.assert_equal("1.2.3", tekton._normalize_version("<v1.2.3"))

	# Normalize version ranges
	assertions.assert_equal("1.2.0", tekton._normalize_version(">=v1.2"))
	assertions.assert_equal("1.0.0", tekton._normalize_version(">=v1"))
}

test_result_satisfies_operator if {
	# >= operator
	tekton._result_satisfies_operator(1, ">=2")
	tekton._result_satisfies_operator(0, ">=2")
	not tekton._result_satisfies_operator(-1, ">=2")

	# > operator
	tekton._result_satisfies_operator(1, ">2")
	not tekton._result_satisfies_operator(0, ">2")
	not tekton._result_satisfies_operator(-1, ">2")

	# <= operator
	not tekton._result_satisfies_operator(1, "<=2")
	tekton._result_satisfies_operator(0, "<=2")
	tekton._result_satisfies_operator(-1, "<=2")

	# < operator
	not tekton._result_satisfies_operator(1, "<2")
	not tekton._result_satisfies_operator(0, "<2")
	tekton._result_satisfies_operator(-1, "<2")
}

# Mock function for ec.oci.image_manifests
_mock_image_manifests(refs) := {ref: {} | some ref in refs}

# Mock function for ec.oci.image_manifest (singular)
_mock_image_manifest(_) := {}

test_mock_image_manifests if {
	result := _mock_image_manifests({"ref1", "ref2"})
	expected := {"ref1": {}, "ref2": {}}
	assertions.assert_equal(expected, result)
}

test_mock_image_manifest if {
	result := _mock_image_manifest("any-ref")
	assertions.assert_equal({}, result)
}

test_unpinned_task_references_digest_shape if {
	every ref in ["registry.local/task:1.0", "registry.local/task:1.0@not-a-digest", "registry.local/task:1.0@sha256:", "registry.local/task:1.0@x:y"] {
		task := {"name": "task", "ref": {"resolver": "bundles", "params": [{"name": "bundle", "value": ref}]}}
		assertions.assert_equal(tekton.unpinned_task_references([task]), {task})
	}
	valid := "registry.local/task:1.0@sha256:01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b"
	tasks := [{"name": "task", "taskRef": {"bundle": valid}}, {"taskSpec": {"steps": []}}, trusted_git_task]
	assertions.assert_empty(tekton.unpinned_task_references(tasks))
	local_task := {"taskRef": {"name": "task"}}
	assertions.assert_equal(tekton.unpinned_task_references([local_task]), {local_task})
}
