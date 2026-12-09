package rpm_ostree_task_test

import rego.v1

import data.lib
import data.lib.assertions
import data.lib.tekton_test
import data.rpm_ostree_task

test_success if {
	slsa_v02_attestation := {"statement": {
		"predicateType": "https://slsa.dev/provenance/v0.2",
		"predicate": {
			"buildType": lib.tekton_pipeline_run,
			"buildConfig": {"tasks": [{
				"name": "rpm-ostree-p",
				"ref": {"kind": "Task", "name": "rpm-ostree"},
				# regal ignore:line-length
				"invocation": {"parameters": {"BUILDER_IMAGE": "registry.local/builder:v0.2@sha256:abc0000000000000000000000000000000000000000000000000000000000abc"}},
			}]},
		},
	}}

	# SLSA v1.0
	_base_task := tekton_test.slsav1_task("rpm-ostree")
	slsa_v1_task = tekton_test.with_params(
		_base_task,
		[{
			"name": "BUILDER_IMAGE",
			"value": "registry.local/builder:v1.0@sha256:bcd0000000000000000000000000000000000000000000000000000000000bcd",
		}],
	)

	slsa_v1_attestation := tekton_test.slsav1_attestation([slsa_v1_task])

	attestations := [slsa_v02_attestation, slsa_v1_attestation]

	assertions.assert_empty(rpm_ostree_task.deny) with input.attestations as attestations
		with data.rule_data.allowed_rpm_ostree_builder_image_prefixes as ["registry.local/builder"]
}

test_builder_image_param_failures if {
	slsa_v02_attestation := {"statement": {
		"predicateType": "https://slsa.dev/provenance/v0.2",
		"predicate": {
			"buildType": lib.tekton_pipeline_run,
			"buildConfig": {"tasks": [
				{
					"name": "rpm-ostree-1",
					"ref": {"kind": "Task", "name": "rpm-ostree"},
					"invocation": {"parameters": {"BUILDER_IMAGE": "registry.local/spam:v0.2"}},
				},
				{
					"name": "rpm-ostree-2",
					"ref": {"kind": "Task", "name": "rpm-ostree"},
					# regal ignore:line-length
					"invocation": {"parameters": {"BUILDER_IMAGE": "registry.local/deprecated:v0.2@sha256:abc0000000000000000000000000000000000000000000000000000000000abc"}},
				},
			]},
		},
	}}

	# SLSA v1.0
	_slsa_v1_task_1_base := tekton_test.slsav1_task("rpm-ostree-1")
	_slsa_v1_task_1_w_name = tekton_test.with_ref_name(_slsa_v1_task_1_base, "rpm-ostree")
	slsa_v1_task_1 = tekton_test.with_params(
		_slsa_v1_task_1_w_name,
		[{
			"name": "BUILDER_IMAGE",
			"value": "registry.local/spam:v1.0",
		}],
	)

	_slsa_v1_task_2_base := tekton_test.slsav1_task("rpm-ostree-2")
	_slsa_v1_task_2_w_name = tekton_test.with_ref_name(_slsa_v1_task_2_base, "rpm-ostree")
	slsa_v1_task_2 = tekton_test.with_params(
		_slsa_v1_task_2_w_name,
		[{
			"name": "BUILDER_IMAGE",
			"value": "registry.local/deprecated:v1.0@sha256:bcd0000000000000000000000000000000000000000000000000000000000bcd",
		}],
	)

	slsa_v1_attestation := tekton_test.slsav1_attestation([slsa_v1_task_1, slsa_v1_task_2])

	attestations := [slsa_v02_attestation, slsa_v1_attestation]

	expected := {
		# Prefix with an expiration date
		{
			"code": "rpm_ostree_task.builder_image_param",
			# regal ignore:line-length
			"msg": "BUILDER_IMAGE \"registry.local/deprecated:v0.2@sha256:abc0000000000000000000000000000000000000000000000000000000000abc\" starts with \"registry.local/deprecated\" prefix that expires on 2099-01-01T00:00:00Z",
			"effective_on": "2099-01-01T00:00:00Z",
		},
		{
			"code": "rpm_ostree_task.builder_image_param",
			# regal ignore:line-length
			"msg": "BUILDER_IMAGE \"registry.local/deprecated:v1.0@sha256:bcd0000000000000000000000000000000000000000000000000000000000bcd\" starts with \"registry.local/deprecated\" prefix that expires on 2099-01-01T00:00:00Z",
			"effective_on": "2099-01-01T00:00:00Z",
		},
		# Prefix not allowed
		{
			"code": "rpm_ostree_task.builder_image_param",
			# regal ignore:line-length
			"msg": "BUILDER_IMAGE \"registry.local/spam:v0.2\" does not start with a pre-approved prefix: registry.local/builder, registry.local/deprecated",
			"effective_on": "2024-03-20T00:00:00Z",
		},
		{
			"code": "rpm_ostree_task.builder_image_param",
			# regal ignore:line-length
			"msg": "BUILDER_IMAGE \"registry.local/spam:v1.0\" does not start with a pre-approved prefix: registry.local/builder, registry.local/deprecated",
			"effective_on": "2024-03-20T00:00:00Z",
		},
		# Not pinned
		{
			"code": "rpm_ostree_task.builder_image_param",
			"msg": "BUILDER_IMAGE \"registry.local/spam:v0.2\" is not pinned to a digest",
			"effective_on": "2024-03-20T00:00:00Z",
		},
		{
			"code": "rpm_ostree_task.builder_image_param",
			"msg": "BUILDER_IMAGE \"registry.local/spam:v1.0\" is not pinned to a digest",
			"effective_on": "2024-03-20T00:00:00Z",
		},
	}

	allowed_prefixes := [
		"registry.local/builder",
		{"value": "registry.local/deprecated", "expires_on": "2099-01-01T00:00:00Z"},
	]

	successors := {object.union(result, {
		"code": "rpm_ostree_task.builder_image_param_v2",
		"effective_on": max([result.effective_on, "2027-01-11T00:00:00Z"]),
	}) |
		some result in expected
	}
	assertions.assert_equal_results_no_collections(expected | successors, rpm_ostree_task.deny) with input.attestations as attestations
		with data.rule_data.allowed_rpm_ostree_builder_image_prefixes as allowed_prefixes
}

test_rule_data_failures if {
	rd := {"allowed_rpm_ostree_builder_image_prefixes": [
		# Unexpected type
		["spam"],
		# Missing required object attributes
		{"expires_on": "2030-01-01T00:00:00Z"},
		# Additional attributes not allowed
		{"spam": "maps", "value": "registry.local/repo", "expires_on": "2030-01-01T00:00:00Z"},
		# Incorrect type attributes
		{"value": 0, "expires_on": 1},
	]}

	expected := {
		{
			"code": "rpm_ostree_task.rule_data",
			# regal ignore:line-length
			"msg": "Rule data allowed_rpm_ostree_builder_image_prefixes has unexpected format: 0: Invalid type. Expected: object, given: array",
			"severity": "failure",
		},
		{
			"code": "rpm_ostree_task.rule_data",
			# regal ignore:line-length
			"msg": "Rule data allowed_rpm_ostree_builder_image_prefixes has unexpected format: 0: Must validate at least one schema (anyOf)",
			"severity": "failure",
		},
		{
			"code": "rpm_ostree_task.rule_data",
			"msg": "Rule data allowed_rpm_ostree_builder_image_prefixes has unexpected format: 1: value is required",
			"severity": "failure",
		},
		{
			"code": "rpm_ostree_task.rule_data",
			# regal ignore:line-length
			"msg": "Rule data allowed_rpm_ostree_builder_image_prefixes has unexpected format: 1: Must validate at least one schema (anyOf)",
			"severity": "failure",
		},
		{
			"code": "rpm_ostree_task.rule_data",
			# regal ignore:line-length
			"msg": "Rule data allowed_rpm_ostree_builder_image_prefixes has unexpected format: 2: Additional property spam is not allowed",
			"severity": "warning",
		},
		{
			"code": "rpm_ostree_task.rule_data",
			# regal ignore:line-length
			"msg": "Rule data allowed_rpm_ostree_builder_image_prefixes has unexpected format: 2: Must validate at least one schema (anyOf)",
			"severity": "failure",
		},
		{
			"code": "rpm_ostree_task.rule_data",
			# regal ignore:line-length
			"msg": "Rule data allowed_rpm_ostree_builder_image_prefixes has unexpected format: 3.expires_on: Invalid type. Expected: string, given: integer",
			"severity": "failure",
		},
		{
			"code": "rpm_ostree_task.rule_data",
			# regal ignore:line-length
			"msg": "Rule data allowed_rpm_ostree_builder_image_prefixes has unexpected format: 3.value: Invalid type. Expected: string, given: integer",
			"severity": "failure",
		},
		{
			"code": "rpm_ostree_task.rule_data",
			# regal ignore:line-length
			"msg": "Rule data allowed_rpm_ostree_builder_image_prefixes has unexpected format: 3: Must validate at least one schema (anyOf)",
			"severity": "failure",
		},
	}

	assertions.assert_equal_results(expected, rpm_ostree_task.deny) with data.rule_data as rd
}

test_ec2239_builder_image_missing_and_malformed if {
	baseline := _builder_shape_results({"BUILDER_IMAGE": "registry.local/builder:latest"})
	count({r | some r in baseline; r.code == "rpm_ostree_task.builder_image_param"}) > 0

	missing := _builder_shape_results({})
	count({r | some r in missing; r.code == "rpm_ostree_task.builder_image_param_v2"}) > 0
	count({r | some r in missing; r.code == "rpm_ostree_task.builder_image_param"}) == 0
	every value in ["", null, 1, false, {}, [], "not-a-pinned-image"] {
		results := _builder_shape_results({"BUILDER_IMAGE": value})
		count({r | some r in results; r.code == "rpm_ostree_task.builder_image_param_v2"}) > 0
	}
}

test_ec2239_builder_image_pinned_and_optional_controls if {
	pinned := "registry.local/builder@sha256:abc0000000000000000000000000000000000000000000000000000000000abc"
	assertions.assert_empty(_builder_shape_results({"BUILDER_IMAGE": pinned}))
	assertions.assert_empty(_builder_shape_results({"BUILDER_IMAGE": pinned, "OPTIONAL": null}))

	# An empty prefix list stays valid rule data. Preserve the legacy prefix-check
	# outcome rather than changing that independent behavior in this fix.
	empty_prefixes := _builder_results_with_prefixes({"BUILDER_IMAGE": pinned}, [])
	assertions.assert_empty({r | some r in empty_prefixes; r.code == "rpm_ostree_task.rule_data"})
	assertions.assert_empty({r | some r in empty_prefixes; contains(r.msg, "must provide BUILDER_IMAGE")})
	legacy := {r.msg | some r in empty_prefixes; r.code == "rpm_ostree_task.builder_image_param"}
	successor := {r.msg | some r in empty_prefixes; r.code == "rpm_ostree_task.builder_image_param_v2"}
	assertions.assert_equal(legacy, successor)

	results := _builder_results_with_prefixes({"BUILDER_IMAGE": pinned}, [{"value": "registry.local/builder", "expires_on": "2026-01-01T00:00:00Z"}])
	successors := {r | some r in results; r.code == "rpm_ostree_task.builder_image_param_v2"}
	count(successors) > 0
	every result in successors {
		result.effective_on == "2027-01-11T00:00:00Z"
	}
}

_builder_shape_results(params) := _builder_results_with_prefixes(params, ["registry.local/builder"])

# Shared test helper: substitute fixtures without repeating mocks in each test.
_builder_results_with_prefixes(params, prefixes) := results if {
	task_v02 := {
		"name": "rpm-ostree",
		"ref": {"kind": "Task", "name": "rpm-ostree"},
		"invocation": {"parameters": params},
	}
	att_v02 := {"statement": {
		"predicateType": "https://slsa.dev/provenance/v0.2",
		"predicate": {"buildType": lib.tekton_pipeline_run, "buildConfig": {"tasks": [task_v02]}},
	}}
	params_v1 := [{"name": name, "value": value} | some name, value in params]
	task_v1 := tekton_test.with_params(tekton_test.slsav1_task("rpm-ostree"), params_v1)
	att_v1 := tekton_test.slsav1_attestation([task_v1])
	results := rpm_ostree_task.deny with input.attestations as [att_v02, att_v1] # regal ignore:with-outside-test-context
		with data.rule_data.allowed_rpm_ostree_builder_image_prefixes as prefixes # regal ignore:with-outside-test-context
}
