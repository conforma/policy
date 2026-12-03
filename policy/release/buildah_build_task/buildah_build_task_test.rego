package buildah_build_task_test

import rego.v1

import data.buildah_build_task

import data.lib
import data.lib.assertions
import data.lib.tekton_test

test_good_dockerfile_param if {
	attestation := _attestation("buildah", {"parameters": {"DOCKERFILE": "./Dockerfile"}}, _results)
	assertions.assert_empty(buildah_build_task.deny) with input.attestations as [attestation]

	task_base := tekton_test.slsav1_task("buildah")
	task_w_params := tekton_test.with_params(task_base, [{"name": "DOCKERFILE", "value": "./Dockerfile"}])
	task_w_results := tekton_test.with_results(task_w_params, _results)

	slsav1_attestation := tekton_test.slsav1_attestation([task_w_results])
	assertions.assert_empty(buildah_build_task.deny) with input.attestations as [slsav1_attestation]
}

# regal ignore:rule-length
test_buildah_tasks if {
	slsav1_attestation := tekton_test.slsav1_attestation([_buildah_task("buildah")])

	expected := {tekton_test.resolved_slsav1_task(
		"buildah",
		[
			{"name": "IMAGE", "value": "quay.io/jstuart/hacbs-docker-build"},
			{"name": "DOCKERFILE", "value": "./image_with_labels/Dockerfile"},
		],
		_results,
	)}
	assertions.assert_equal(expected, buildah_build_task._buildah_tasks) with input.attestations as [slsav1_attestation]
}

test_dockerfile_param_https_source if {
	expected := {{
		"code": "buildah_build_task.buildah_uses_local_dockerfile",
		"msg": "DOCKERFILE param value (https://Dockerfile) is an external source",
	}}

	attestation := _attestation("buildah", {"parameters": {"DOCKERFILE": "https://Dockerfile"}}, _results)
	assertions.assert_equal_results(expected, buildah_build_task.deny) with input.attestations as [attestation]

	ext_source_task_base := tekton_test.slsav1_task("buildah")
	ext_source_task_w_params = tekton_test.with_params(
		ext_source_task_base,
		[
			{
				"name": "IMAGE",
				"value": "quay.io/jstuart/hacbs-docker-build",
			},
			{
				"name": "DOCKERFILE",
				"value": "https://Dockerfile",
			},
		],
	)
	ext_source_task_full = tekton_test.with_results(ext_source_task_w_params, _results)

	slsav1_attestation := tekton_test.slsav1_attestation([ext_source_task_full])
	assertions.assert_equal_results(expected, buildah_build_task.deny) with input.attestations as [slsav1_attestation]
}

test_dockerfile_param_http_source if {
	expected := {{
		"code": "buildah_build_task.buildah_uses_local_dockerfile",
		"msg": "DOCKERFILE param value (http://Dockerfile) is an external source",
	}}
	attestation := _attestation("buildah", {"parameters": {"DOCKERFILE": "http://Dockerfile"}}, _results)
	assertions.assert_equal_results(expected, buildah_build_task.deny) with input.attestations as [attestation]

	ext_source_task_base := tekton_test.slsav1_task("buildah")
	ext_source_task_w_params = tekton_test.with_params(
		ext_source_task_base,
		[
			{
				"name": "IMAGE",
				"value": "quay.io/jstuart/hacbs-docker-build",
			},
			{
				"name": "DOCKERFILE",
				"value": "http://Dockerfile",
			},
		],
	)
	ext_source_task_full = tekton_test.with_results(ext_source_task_w_params, _results)

	slsav1_attestation := tekton_test.slsav1_attestation([ext_source_task_full])
	assertions.assert_equal_results(expected, buildah_build_task.deny) with input.attestations as [slsav1_attestation]
}

test_missing_pipeline_run_attestations if {
	attestation := {"statement": {
		"predicateType": "https://slsa.dev/provenance/v0.2",
		"predicate": {"buildType": "something/else"},
	}}
	assertions.assert_empty(buildah_build_task.deny) with input.attestations as [attestation]

	slsav1_attestation := tekton_test.slsav1_attestation([])
	assertions.assert_empty(buildah_build_task.deny) with input.attestations as [slsav1_attestation]
}

# regal ignore:rule-length
test_multiple_buildah_tasks if {
	attestation := {"statement": {
		"predicateType": "https://slsa.dev/provenance/v0.2",
		"predicate": {
			"buildType": lib.tekton_pipeline_run,
			"buildConfig": {"tasks": [
				{
					"name": "b1",
					"ref": {"kind": "Task", "name": "buildah", "bundle": _bundle},
					"invocation": {"parameters": {"DOCKERFILE": "one/Dockerfile"}},
				},
				{
					"name": "b2",
					"ref": {"kind": "Task", "name": "buildah", "bundle": _bundle},
					"invocation": {"parameters": {"DOCKERFILE": "two/Dockerfile"}},
				},
			]},
		},
	}}
	assertions.assert_empty(buildah_build_task.deny) with input.attestations as [attestation]

	tasks := [
		_buildah_task("buildah"),
		_buildah_task("task1"),
		_buildah_task("task2"),
		_buildah_task("task3"),
	]

	slsav1_attestation := tekton_test.slsav1_attestation(tasks)
	assertions.assert_empty(buildah_build_task.deny) with input.attestations as [slsav1_attestation]
}

# regal ignore:rule-length
test_multiple_buildah_tasks_one_with_external_dockerfile if {
	attestation := {"statement": {
		"predicateType": "https://slsa.dev/provenance/v0.2",
		"predicate": {
			"buildType": lib.tekton_pipeline_run,
			"buildConfig": {"tasks": [
				{
					"name": "b1",
					"ref": {"kind": "Task", "name": "buildah", "bundle": _bundle},
					"invocation": {"parameters": {"DOCKERFILE": "one/Dockerfile"}},
					"results": _results,
				},
				{
					"name": "b2",
					"invocation": {"parameters": {"DOCKERFILE": "http://Dockerfile"}},
					"ref": {"kind": "Task", "name": "buildah", "bundle": _bundle},
					"results": _results,
				},
			]},
		},
	}}
	expected := {{
		"code": "buildah_build_task.buildah_uses_local_dockerfile",
		"msg": "DOCKERFILE param value (http://Dockerfile) is an external source",
	}}
	assertions.assert_equal_results(expected, buildah_build_task.deny) with input.attestations as [attestation]

	ext_source_task_base := tekton_test.slsav1_task("buildah")
	ext_source_task_w_params = tekton_test.with_params(
		ext_source_task_base,
		[
			{
				"name": "IMAGE",
				"value": "quay.io/jstuart/hacbs-docker-build",
			},
			{
				"name": "DOCKERFILE",
				"value": "http://Dockerfile",
			},
		],
	)
	ext_source_task_full = tekton_test.with_results(ext_source_task_w_params, _results)

	tasks := [
		_buildah_task("buildah"),
		_buildah_task("task1"),
		_buildah_task("task2"),
		_buildah_task("task3"),
		ext_source_task_full,
	]

	slsav1_attestation := tekton_test.slsav1_attestation(tasks)

	assertions.assert_equal_results(expected, buildah_build_task.deny) with input.attestations as [slsav1_attestation]
}

test_add_capabilities_param if {
	expected := {{
		"code": "buildah_build_task.add_capabilities_param",
		"msg": "ADD_CAPABILITIES parameter is not allowed",
	}}

	_task1_base := tekton_test.slsav1_task("buildah")
	_task1_w_params = tekton_test.with_params(
		_task1_base,
		[
			{
				"name": "IMAGE",
				"value": "quay.io/jstuart/hacbs-docker-build",
			},
			{
				"name": "DOCKERFILE",
				"value": "./image_with_labels/Dockerfile",
			},
			{
				"name": "ADD_CAPABILITIES",
				"value": "spam",
			},
		],
	)
	task1 = tekton_test.with_results(_task1_w_params, _results)

	attestation := tekton_test.slsav1_attestation([task1])
	assertions.assert_equal_results(expected, buildah_build_task.deny) with input.attestations as [attestation]

	_task2_base := tekton_test.slsav1_task("buildah")
	_task2_w_params = tekton_test.with_params(
		_task2_base,
		[
			{
				"name": "IMAGE",
				"value": "quay.io/jstuart/hacbs-docker-build",
			},
			{
				"name": "DOCKERFILE",
				"value": "./image_with_labels/Dockerfile",
			},
			{
				"name": "ADD_CAPABILITIES",
				"value": "   ",
			},
		],
	)
	task2 = tekton_test.with_results(_task2_w_params, _results)

	attestation_spaces := tekton_test.slsav1_attestation([task2])
	assertions.assert_empty(buildah_build_task.deny) with input.attestations as [attestation_spaces]
}

test_platform_param_disallowed if {
	_anchoring_warning := {
		"code": "buildah_build_task.disallowed_platform_patterns_pattern",
		# regal ignore:line-length
		"msg": "Pattern \".*root.*\" in disallowed_platform_patterns is not effectively anchored with ^",
		"severity": "warning",
	}
	_anchoring_warning_v2 := {
		"code": "buildah_build_task.disallowed_platform_patterns_pattern_v2",
		# regal ignore:line-length
		"msg": "Pattern \".*root.*\" in disallowed_platform_patterns is not effectively anchored with ^",
		"severity": "warning",
	}

	expected := {
		{
			"code": "buildah_build_task.platform_param",
			"msg": "PLATFORM parameter value \"linux-root/arm64\" is disallowed by regex \".*root.*\"",
		},
		_anchoring_warning,
		_anchoring_warning_v2,
	}

	_task1_base := tekton_test.slsav1_task("buildah")
	_task1_w_params = tekton_test.with_params(
		_task1_base,
		[
			{
				"name": "IMAGE",
				"value": "quay.io/jstuart/hacbs-docker-build",
			},
			{
				"name": "DOCKERFILE",
				"value": "./image_with_labels/Dockerfile",
			},
			{
				"name": "PLATFORM",
				"value": "linux-root/arm64",
			},
		],
	)
	task1 = tekton_test.with_results(_task1_w_params, _results)

	_task2_base := tekton_test.slsav1_task("buildah")
	_task2_w_params = tekton_test.with_params(
		_task2_base,
		[
			{
				"name": "IMAGE",
				"value": "quay.io/jstuart/hacbs-docker-build",
			},
			{
				"name": "DOCKERFILE",
				"value": "./image_with_labels/Dockerfile",
			},
			{
				"name": "PLATFORM",
				"value": "linux/arm64",
			},
		],
	)
	task2 = tekton_test.with_results(_task2_w_params, _results)

	# regal ignore:line-length
	assertions.assert_equal_results(expected, buildah_build_task.deny) with input.attestations as [tekton_test.slsav1_attestation([task1])]
		with data.rule_data.disallowed_platform_patterns as [".*root.*"]

	assertions.assert_equal_results({_anchoring_warning, _anchoring_warning_v2}, buildah_build_task.deny) with input.attestations as [tekton_test.slsav1_attestation([task2])]
		with data.rule_data.disallowed_platform_patterns as [".*root.*"]
}

test_plat_patterns_rule_data_validation if {
	d := {"disallowed_platform_patterns": [
		# Wrong type and invalid regex
		1,
		# Duplicated items
		".*foo",
		".*foo",
		# Invalid regex in rego
		"(?=a)?b",
	]}

	expected := {
		{
			"code": "buildah_build_task.disallowed_platform_patterns_pattern",
			# regal ignore:line-length
			"msg": "Rule data disallowed_platform_patterns has unexpected format: 0: Invalid type. Expected: string, given: integer",
			"severity": "failure",
		},
		{
			"code": "buildah_build_task.disallowed_platform_patterns_pattern",
			"msg": "'\\x01' is not a valid regular expression in rego",
			"severity": "failure",
		},
		{
			"code": "buildah_build_task.disallowed_platform_patterns_pattern",
			"msg": "Rule data disallowed_platform_patterns has unexpected format: (Root): array items[1,2] must be unique",
			"severity": "failure",
		},
		{
			"code": "buildah_build_task.disallowed_platform_patterns_pattern",
			"msg": "\"(?=a)?b\" is not a valid regular expression in rego",
			"severity": "failure",
		},
		{
			"code": "buildah_build_task.disallowed_platform_patterns_pattern",
			# regal ignore:line-length
			"msg": "Pattern \".*foo\" in disallowed_platform_patterns is not effectively anchored with ^",
			"severity": "warning",
		},
		{
			"code": "buildah_build_task.disallowed_platform_patterns_pattern",
			# regal ignore:line-length
			"msg": "Pattern \"(?=a)?b\" in disallowed_platform_patterns is not effectively anchored with ^",
			"severity": "warning",
		},
		{
			"code": "buildah_build_task.disallowed_platform_patterns_pattern_v2",
			# regal ignore:line-length
			"msg": "Rule data disallowed_platform_patterns has unexpected format: 0: Invalid type. Expected: string, given: integer",
			"severity": "failure",
		},
		{
			"code": "buildah_build_task.disallowed_platform_patterns_pattern_v2",
			# regal ignore:line-length
			"msg": "Rule data disallowed_platform_patterns has unexpected format: (Root): array items[1,2] must be unique",
			"severity": "failure",
		},
		{
			"code": "buildah_build_task.disallowed_platform_patterns_pattern_v2",
			"msg": "'\\x01' is not a valid regular expression in rego",
			"severity": "failure",
		},
		{
			"code": "buildah_build_task.disallowed_platform_patterns_pattern_v2",
			"msg": "\"(?=a)?b\" is not a valid regular expression in rego",
			"severity": "failure",
		},
		{
			"code": "buildah_build_task.disallowed_platform_patterns_pattern_v2",
			# regal ignore:line-length
			"msg": "Pattern \".*foo\" in disallowed_platform_patterns is not effectively anchored with ^",
			"severity": "warning",
		},
		{
			"code": "buildah_build_task.disallowed_platform_patterns_pattern_v2",
			# regal ignore:line-length
			"msg": "Pattern \"(?=a)?b\" in disallowed_platform_patterns is not effectively anchored with ^",
			"severity": "warning",
		},
	}

	assertions.assert_equal_results(buildah_build_task.deny, expected) with data.rule_data as d
}

test_plat_patterns_anchoring_warning if {
	d_unanchored := {"disallowed_platform_patterns": ["linux/amd64"]}
	expected_warn := {
		{
			"code": "buildah_build_task.disallowed_platform_patterns_pattern",
			# regal ignore:line-length
			"msg": "Pattern \"linux/amd64\" in disallowed_platform_patterns is not effectively anchored with ^",
			"severity": "warning",
		},
		{
			"code": "buildah_build_task.disallowed_platform_patterns_pattern_v2",
			# regal ignore:line-length
			"msg": "Pattern \"linux/amd64\" in disallowed_platform_patterns is not effectively anchored with ^",
			"severity": "warning",
		},
	}
	assertions.assert_equal_results(buildah_build_task.deny, expected_warn) with data.rule_data as d_unanchored

	d_anchored := {"disallowed_platform_patterns": ["^linux/amd64$"]}
	assertions.assert_empty(buildah_build_task.deny) with data.rule_data as d_anchored

	d_ineffective := {"disallowed_platform_patterns": ["^.*linux/amd64"]}
	assertions.assert_not_empty(buildah_build_task.deny) with data.rule_data as d_ineffective
}

# A present but scalar `disallowed_platform_patterns` value must produce a format
# rejection from the v2 rule instead of silently skipping the check. The legacy
# disallowed_platform_patterns_pattern is untouched: a builtin error in its schema
# validation still suppresses its result, which is the gap the v2 rule closes.
# The platform_param consumer and the regex-validity and anchoring checks are
# silently undefined for a scalar, so only the v2 rule fires.
test_plat_patterns_rule_data_v2_scalar_rejected if {
	attestation := _attestation("buildah", {"parameters": {"PLATFORM": "linux-root/arm64"}}, _results)

	expected_int := {{
		"code": "buildah_build_task.disallowed_platform_patterns_pattern_v2",
		# regal ignore:line-length
		"msg": "Rule data disallowed_platform_patterns has unexpected format: (Root): Invalid type. Expected: array, given: integer",
		"severity": "failure",
	}}
	assertions.assert_equal_results(buildah_build_task.deny, expected_int) with input.attestations as [attestation]
		with data.rule_data as {"disallowed_platform_patterns": 1}

	expected_str := {{
		"code": "buildah_build_task.disallowed_platform_patterns_pattern_v2",
		# regal ignore:line-length
		"msg": "Rule data disallowed_platform_patterns has unexpected format: (Root): Invalid type. Expected: array, given: string",
		"severity": "failure",
	}}
	assertions.assert_equal_results(buildah_build_task.deny, expected_str) with input.attestations as [attestation]
		with data.rule_data as {"disallowed_platform_patterns": "x"}

	expected_bool := {{
		"code": "buildah_build_task.disallowed_platform_patterns_pattern_v2",
		# regal ignore:line-length
		"msg": "Rule data disallowed_platform_patterns has unexpected format: (Root): Invalid type. Expected: array, given: boolean",
		"severity": "failure",
	}}
	assertions.assert_equal_results(buildah_build_task.deny, expected_bool) with input.attestations as [attestation]
		with data.rule_data as {"disallowed_platform_patterns": true}
}

# A string value is malformed even when it contains JSON text for a valid array:
# the legacy rule parses the JSON text and accepts it as a valid empty array,
# while the v2 rule rejects the string itself. A native empty array stays a
# valid intentional no-op that disables the restriction.
test_plat_patterns_rule_data_v2_json_text_string_rejected if {
	attestation := _attestation("buildah", {"parameters": {"PLATFORM": "linux-root/arm64"}}, _results)

	expected := {{
		"code": "buildah_build_task.disallowed_platform_patterns_pattern_v2",
		# regal ignore:line-length
		"msg": "Rule data disallowed_platform_patterns has unexpected format: (Root): Invalid type. Expected: array, given: string",
		"severity": "failure",
	}}
	assertions.assert_equal_results(buildah_build_task.deny, expected) with input.attestations as [attestation]
		with data.rule_data as {"disallowed_platform_patterns": "[]"}

	assertions.assert_empty(buildah_build_task.deny) with input.attestations as [attestation]
		with data.rule_data as {"disallowed_platform_patterns": []}
}

# A malformed high-priority override must be rejected rather than silently
# falling back to valid lower-priority data.
test_plat_patterns_rule_data_v2_precedence if {
	attestation := _attestation("buildah", {"parameters": {"PLATFORM": "linux-root/arm64"}}, _results)

	expected := {{
		"code": "buildah_build_task.disallowed_platform_patterns_pattern_v2",
		# regal ignore:line-length
		"msg": "Rule data disallowed_platform_patterns has unexpected format: (Root): Invalid type. Expected: array, given: integer",
		"severity": "failure",
	}}

	assertions.assert_equal_results(buildah_build_task.deny, expected) with input.attestations as [attestation]
		with data.rule_data_custom as {"disallowed_platform_patterns": 1}
		with data.rule_data as {"disallowed_platform_patterns": ["^linux-root/"]}
}

# Valid rule data still reaches the platform_param consumer: a PLATFORM value
# matching a disallowed pattern is denied, a nonmatching value passes, and a
# native empty list disables the restriction.
test_plat_patterns_rule_data_valid_controls if {
	attestation_matching := _attestation("buildah", {"parameters": {"PLATFORM": "linux-root/arm64"}}, _results)
	attestation_passing := _attestation("buildah", {"parameters": {"PLATFORM": "linux/arm64"}}, _results)

	d := {"disallowed_platform_patterns": ["^linux-root/"]}

	expected := {{
		"code": "buildah_build_task.platform_param",
		"msg": "PLATFORM parameter value \"linux-root/arm64\" is disallowed by regex \"^linux-root/\"",
	}}
	assertions.assert_equal_results(buildah_build_task.deny, expected) with input.attestations as [attestation_matching]
		with data.rule_data as d

	assertions.assert_empty(buildah_build_task.deny) with input.attestations as [attestation_passing]
		with data.rule_data as d

	assertions.assert_empty(buildah_build_task.deny) with input.attestations as [attestation_matching]
		with data.rule_data as {"disallowed_platform_patterns": []}
}

# Shape controls locking in the current behavior of both format rules for a null
# value and a wrong-container value.
test_plat_patterns_rule_data_shape_controls if {
	attestation := _attestation("buildah", {"parameters": {"PLATFORM": "linux/arm64"}}, _results)

	expected_null := {
		{
			"code": "buildah_build_task.disallowed_platform_patterns_pattern",
			# regal ignore:line-length
			"msg": "Rule data disallowed_platform_patterns has unexpected format: Provided empty document for schema validation",
			"severity": "failure",
		},
		{
			"code": "buildah_build_task.disallowed_platform_patterns_pattern_v2",
			# regal ignore:line-length
			"msg": "Rule data disallowed_platform_patterns has unexpected format: Provided empty document for schema validation",
			"severity": "failure",
		},
	}
	assertions.assert_equal_results(buildah_build_task.deny, expected_null) with input.attestations as [attestation]
		with data.rule_data as {"disallowed_platform_patterns": null}

	# A wrong-container object value is rejected by both format rules; its values
	# still reach the platform_param consumer, which is existing behavior.
	expected_object := {
		{
			"code": "buildah_build_task.disallowed_platform_patterns_pattern",
			# regal ignore:line-length
			"msg": "Rule data disallowed_platform_patterns has unexpected format: (Root): Invalid type. Expected: array, given: object",
			"severity": "failure",
		},
		{
			"code": "buildah_build_task.disallowed_platform_patterns_pattern_v2",
			# regal ignore:line-length
			"msg": "Rule data disallowed_platform_patterns has unexpected format: (Root): Invalid type. Expected: array, given: object",
			"severity": "failure",
		},
		{
			"code": "buildah_build_task.platform_param",
			"msg": "PLATFORM parameter value \"linux/arm64\" is disallowed by regex \"^linux/\"",
		},
	}
	assertions.assert_equal_results(buildah_build_task.deny, expected_object) with input.attestations as [attestation]
		with data.rule_data as {"disallowed_platform_patterns": {"linux": "^linux/"}}
}

test_privileged_nested_param if {
	expected := {{
		"code": "buildah_build_task.privileged_nested_param",
		"msg": "setting PRIVILEGED_NESTED parameter to true is not allowed",
	}}

	_task_base := tekton_test.slsav1_task("buildah")
	_task_w_params = tekton_test.with_params(
		_task_base,
		[
			{
				"name": "IMAGE",
				"value": "quay.io/jstuart/hacbs-docker-build",
			},
			{
				"name": "DOCKERFILE",
				"value": "./image_with_labels/Dockerfile",
			},
			{
				"name": "PRIVILEGED_NESTED",
				"value": "true",
			},
		],
	)
	task = tekton_test.with_results(_task_w_params, _results)

	attestation := tekton_test.slsav1_attestation([task])
	assertions.assert_equal_results(expected, buildah_build_task.deny) with input.attestations as [attestation]

	_task_empty_base := tekton_test.slsav1_task("buildah")
	_task_empty_w_params = tekton_test.with_params(
		_task_empty_base,
		[
			{
				"name": "IMAGE",
				"value": "quay.io/jstuart/hacbs-docker-build",
			},
			{
				"name": "DOCKERFILE",
				"value": "./image_with_labels/Dockerfile",
			},
			{
				"name": "PRIVILEGED_NESTED",
				"value": "",
			},
		],
	)
	task_empty = tekton_test.with_results(_task_empty_w_params, _results)

	attestation_empty := tekton_test.slsav1_attestation([task_empty])
	assertions.assert_empty(buildah_build_task.deny) with input.attestations as [attestation_empty]

	_task_false_base := tekton_test.slsav1_task("buildah")
	_task_false_w_params = tekton_test.with_params(
		_task_false_base,
		[
			{
				"name": "IMAGE",
				"value": "quay.io/jstuart/hacbs-docker-build",
			},
			{
				"name": "DOCKERFILE",
				"value": "./image_with_labels/Dockerfile",
			},
			{
				"name": "PRIVILEGED_NESTED",
				"value": "false",
			},
		],
	)
	task_false = tekton_test.with_results(_task_false_w_params, _results)

	attestation_false := tekton_test.slsav1_attestation([task_false])
	assertions.assert_empty(buildah_build_task.deny) with input.attestations as [attestation_false]
}

# A present but non-string build task parameter must be rejected as malformed
# instead of being silently ignored by the string-only checks.
test_malformed_parameter if {
	_malformed_denies("DOCKERFILE", null)
	_malformed_denies("ADD_CAPABILITIES", 42)
	_malformed_denies("PLATFORM", ["linux/amd64"])
	_malformed_denies("PRIVILEGED_NESTED", {"nested": true})
}

# A malformed parameter container hides every parameter from the string checks, so
# it must be reported explicitly rather than silently passing.
test_malformed_parameter_container if {
	expected := {{
		"code": "buildah_build_task.malformed_parameter",
		"msg": "The buildah build task parameters are malformed",
	}}

	# v0.2 invocation.parameters as an array or a string.
	v02_array := _attestation("buildah", {"parameters": ["DOCKERFILE"]}, _results)
	assertions.assert_equal_results(expected, buildah_build_task.deny) with input.attestations as [v02_array]

	v02_string := _attestation("buildah", {"parameters": "DOCKERFILE"}, _results)
	assertions.assert_equal_results(expected, buildah_build_task.deny) with input.attestations as [v02_string]

	# v1 spec.params as an object instead of an array.
	v1_obj_base := tekton_test.slsav1_task("buildah")
	v1_obj_task := tekton_test.with_results(
		json.patch(v1_obj_base, [{"op": "replace", "path": "/spec/params", "value": {"DOCKERFILE": "./Dockerfile"}}]),
		_results,
	)
	v1_obj_att := tekton_test.slsav1_attestation([v1_obj_task])
	assertions.assert_equal_results(expected, buildah_build_task.deny) with input.attestations as [v1_obj_att]

	# v1 params entry missing its value key.
	v1_entry_base := tekton_test.slsav1_task("buildah")
	v1_entry_params := tekton_test.with_params(v1_entry_base, [{"name": "DOCKERFILE"}])
	v1_entry_task := tekton_test.with_results(v1_entry_params, _results)
	v1_entry_att := tekton_test.slsav1_attestation([v1_entry_task])
	assertions.assert_equal_results(expected, buildah_build_task.deny) with input.attestations as [v1_entry_att]
}

# Omitted optional parameters remain optional and do not produce a malformed result.
test_malformed_parameter_absent_ok if {
	attestation := _attestation("buildah", {"parameters": {"DOCKERFILE": "./Dockerfile"}}, _results)
	assertions.assert_empty(buildah_build_task._malformed_params) with input.attestations as [attestation]
}

# _malformed_denies asserts that a non-string value for the named parameter emits
# the malformed_parameter denial, for both the v0.2 parameter map and the v1
# parameter array representations.
_malformed_denies(pname, pvalue) if {
	expected := {{
		"code": "buildah_build_task.malformed_parameter",
		"msg": sprintf("The %q parameter of the buildah build task must be a string", [pname]),
	}}

	# v0.2 parameter map
	v02 := _attestation("buildah", {"parameters": {pname: pvalue}}, _results)

	# regal ignore:with-outside-test-context
	assertions.assert_equal_results(expected, buildah_build_task.deny) with input.attestations as [v02]

	# v1 parameter array
	v1_base := tekton_test.slsav1_task("buildah")
	v1_params := tekton_test.with_params(v1_base, [{"name": pname, "value": pvalue}])
	v1_task := tekton_test.with_results(v1_params, _results)
	v1_att := tekton_test.slsav1_attestation([v1_task])

	# regal ignore:with-outside-test-context
	assertions.assert_equal_results(expected, buildah_build_task.deny) with input.attestations as [v1_att]
}

_attestation(task_name, params, results) := {"statement": {
	"predicateType": "https://slsa.dev/provenance/v0.2",
	"predicate": {
		"buildType": lib.tekton_pipeline_run,
		"buildConfig": {"tasks": [{
			"name": task_name,
			"ref": {"kind": "Task", "name": task_name, "bundle": _bundle},
			"invocation": params,
			"results": results,
		}]},
	},
}}

_buildah_task(ref_name) := task if {
	_task_base := tekton_test.slsav1_task("buildah")
	_task_w_name = tekton_test.with_ref_name(_task_base, ref_name)
	_task_w_params = tekton_test.with_params(
		_task_w_name,
		[
			{
				"name": "IMAGE",
				"value": "quay.io/jstuart/hacbs-docker-build",
			},
			{
				"name": "DOCKERFILE",
				"value": "./image_with_labels/Dockerfile",
			},
		],
	)
	task = tekton_test.with_results(_task_w_params, _results)
}

_bundle := "registry.img/spam@sha256:4e388ab32b10dc8dbc7e28144f552830adc74787c1e2c0824032078a79f227fb"

_results := [
	{
		"name": "IMAGE_DIGEST",
		"value": "sha256:0a50000000000000000000000000000000000000000000000000000000000a50",
	},
	{
		"name": "IMAGE_URL",
		# regal ignore:line-length
		"value": "quay.io/jstuart/hacbs-docker-build:tag@sha256:0a50000000000000000000000000000000000000000000000000000000000a50",
	},
]
