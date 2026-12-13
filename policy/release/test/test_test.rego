package test_test

import rego.v1

import data.lib
import data.lib.assertions
import data.lib.tekton_test
import data.lib_test
import data.test

# Because TEST_OUTPUT isn't in the task results, the lib.results_from_tests will be empty
test_needs_non_empty_data if {
	_task_base := tekton_test.slsav1_task("task2")
	slsav1_task = tekton_test.with_results(
		_task_base,
		[{"name": "NOT_TEST_OUTPUT", "type": "string", "value": {}}],
	)

	attestations := [
		lib_test.att_mock_helper_ref("NOT_TEST_OUTPUT", {}, "task1", _bundle),
		tekton_test.slsav1_attestation([slsav1_task]),
	]
	assertions.assert_equal_results(test.deny, {{
		"code": "test.test_data_found",
		"msg": "No test data found",
	}}) with input.attestations as attestations
}

# Because TEST_OUTPUT isn't in the task results, the lib.results_from_tests will be empty
test_rpm_needs_non_empty_data if {
	_task_base := tekton_test.slsav1_task("task2")
	slsav1_task = tekton_test.with_results(
		_task_base,
		[{"name": "NOT_TEST_OUTPUT", "type": "string", "value": {}}],
	)

	attestations := [
		lib_test.att_mock_helper_ref("NOT_TEST_OUTPUT", {}, "task1", _bundle),
		tekton_test.slsav1_attestation([slsav1_task]),
	]
	assertions.assert_equal_results(test.warn, {{
		"code": "test.rpm_test_data_found",
		"msg": "No RPM test data found",
	}}) with input.attestations as attestations
}

# There is a test result, but the data inside it doesn't include the "result" key
test_needs_tests_with_results if {
	_task_base := tekton_test.slsav1_task("task2")
	slsav1_task = tekton_test.with_results(
		_task_base,
		[{
			"name": lib.task_test_result_name,
			"value": {"rezult": "SUCCESS"},
		}],
	)

	attestations := [
		lib_test.att_mock_helper_ref(
			lib.task_test_result_name, {"rezult": "SUCCESS"},
			"task1", _bundle,
		),
		tekton_test.slsav1_attestation([slsav1_task]),
	]
	assertions.assert_equal_results(test.deny, {{
		"code": "test.test_results_found",
		"msg": "Found tests without results",
	}}) with input.attestations as attestations
}

test_needs_tests_with_results_mixed if {
	_task_bad_base := tekton_test.slsav1_task("task3")
	slsav1_bad_task = tekton_test.with_results(
		_task_bad_base,
		[{
			"name": lib.task_test_result_name,
			"value": {"rezult": "SUCCESS"},
		}],
	)

	_task_good_base := tekton_test.slsav1_task("task4")
	slsav1_good_task = tekton_test.with_results(
		_task_good_base,
		[{
			"name": lib.task_test_result_name,
			"value": {"result": "SUCCESS"},
		}],
	)

	attestations := [
		lib_test.att_mock_helper_ref(lib.task_test_result_name, {"result": "SUCCESS"}, "task1", _bundle),
		lib_test.att_mock_helper_ref(lib.task_test_result_name, {"rezult": "SUCCESS"}, "task2", _bundle),
		tekton_test.slsav1_attestation([slsav1_good_task, slsav1_bad_task]),
	]
	assertions.assert_equal_results(test.deny, {{
		"code": "test.test_results_found",
		"msg": "Found tests without results",
	}}) with input.attestations as attestations
}

test_success_data if {
	_slsav1_good_base := tekton_test.slsav1_task("task1")
	slsav1_good_task = tekton_test.with_results(
		_slsav1_good_base,
		[{
			"name": lib.task_test_result_name,
			"value": {"result": "SUCCESS"},
		}],
	)

	attestations := [
		lib_test.att_mock_helper_ref(lib.task_test_result_name, {"result": "SUCCESS"}, "task1", _bundle),
		tekton_test.slsav1_attestation([slsav1_good_task]),
	]
	assertions.assert_empty(test.deny) with input.attestations as attestations
}

mock_a_failing_test := lib_test.att_mock_helper_ref(
	lib.task_test_result_name,
	{"result": "FAILURE"}, "failed_1", _bundle,
)

test_failure_data if {
	_task_base := tekton_test.slsav1_task("task1")
	slsav1_task = tekton_test.with_results(
		_task_base,
		[{
			"name": lib.task_test_result_name,
			"value": {"result": "FAILURE"},
		}],
	)

	attestations := [
		lib_test.att_mock_helper_ref(
			lib.task_test_result_name,
			{"result": "FAILURE"}, "failed_1", _bundle,
		),
		tekton_test.slsav1_attestation([slsav1_task]),
	]

	assertions.assert_empty(test.warn) with input.attestations as attestations
	assertions.assert_equal_results(test.deny, {
		{
			"code": "test.no_failed_tests",
			"msg": "The Task \"failed_1\" from the build Pipeline reports a failed test",
			"term": "failed_1",
		},
		{
			"code": "test.no_failed_tests",
			"msg": "The Task \"task1\" from the build Pipeline reports a failed test",
			"term": "task1",
		},
	}) with input.attestations as attestations

	# Failed informative tests cause warnings, not violations
	assertions.assert_empty(test.deny) with input.attestations as attestations
		with data.rule_data.informative_tests as ["task1", "failed_1"]
	assertions.assert_equal_results(test.warn, {
		{
			"code": "test.no_failed_informative_tests",
			"msg": "The Task \"failed_1\" from the build Pipeline reports a failed informative test",
			"term": "failed_1",
		},
		{
			"code": "test.no_failed_informative_tests",
			"msg": "The Task \"task1\" from the build Pipeline reports a failed informative test",
			"term": "task1",
		},
	}) with input.attestations as attestations
		with data.rule_data.informative_tests as ["task1", "failed_1"]
}

mock_an_errored_test := lib_test.att_mock_helper_ref(
	lib.task_test_result_name,
	{"result": "ERROR"}, "errored_1", _bundle,
)

test_error_data if {
	_task_base := tekton_test.slsav1_task("errored_2")
	slsav1_task = tekton_test.with_results(
		_task_base,
		[{
			"name": lib.task_test_result_name,
			"value": {"result": "ERROR"},
		}],
	)

	attestations := [
		lib_test.att_mock_helper_ref(
			lib.task_test_result_name,
			{"result": "ERROR"}, "errored_1", _bundle,
		),
		tekton_test.slsav1_attestation([slsav1_task]),
	]
	assertions.assert_equal_results(test.deny, {
		{
			"code": "test.no_erred_tests",
			"msg": "The Task \"errored_1\" from the build Pipeline reports a test erred",
			"term": "errored_1",
		},
		{
			"code": "test.no_erred_tests",
			"msg": "The Task \"errored_2\" from the build Pipeline reports a test erred",
			"term": "errored_2",
		},
	}) with input.attestations as attestations
}

test_mix_data if {
	v02_tasks := [
		mock_a_failing_test.statement.predicate.buildConfig.tasks[0],
		mock_an_errored_test.statement.predicate.buildConfig.tasks[0],
	]
	v02_attestation := {"statement": {
		"predicateType": "https://slsa.dev/provenance/v0.2",
		"predicate": {
			"buildType": lib.tekton_pipeline_run,
			"buildConfig": {"tasks": v02_tasks},
		},
	}}

	_task_base_errored := tekton_test.slsav1_task("errored_2")
	slsav1_errored_task = tekton_test.with_results(
		_task_base_errored,
		[{
			"name": lib.task_test_result_name,
			"value": {"result": "ERROR"},
		}],
	)

	_task_base_failed := tekton_test.slsav1_task("failed_2")
	slsav1_failed_task = tekton_test.with_results(
		_task_base_failed,
		[{
			"name": lib.task_test_result_name,
			"value": {"result": "FAILURE"},
		}],
	)

	v1_attestation := tekton_test.slsav1_attestation([slsav1_failed_task, slsav1_errored_task])

	attestations := [v02_attestation, v1_attestation]

	assertions.assert_equal_results(test.deny, {
		{
			"code": "test.no_failed_tests",
			"msg": "The Task \"failed_1\" from the build Pipeline reports a failed test",
			"term": "failed_1",
		},
		{
			"code": "test.no_failed_tests",
			"msg": "The Task \"failed_2\" from the build Pipeline reports a failed test",
			"term": "failed_2",
		},
		{
			"code": "test.no_erred_tests",
			"msg": "The Task \"errored_1\" from the build Pipeline reports a test erred",
			"term": "errored_1",
		},
		{
			"code": "test.no_erred_tests",
			"msg": "The Task \"errored_2\" from the build Pipeline reports a test erred",
			"term": "errored_2",
		},
	}) with input.attestations as attestations
}

test_skipped_is_not_warning if {
	_task_base := tekton_test.slsav1_task("skipped_2")
	slsav1_task = tekton_test.with_results(
		_task_base,
		[{
			"name": lib.task_test_result_name,
			"value": {"result": "SKIPPED"},
		}],
	)

	attestations := [
		lib_test.att_mock_helper_ref(
			lib.task_test_result_name,
			{"result": "SKIPPED"}, "skipped_1", _bundle,
		),
		tekton_test.slsav1_attestation([slsav1_task]),
	]
	assertions.assert_empty(test.warn) with input.attestations as attestations
}

test_skipped_is_deny if {
	_task_base := tekton_test.slsav1_task("skipped_2")
	slsav1_task = tekton_test.with_results(
		_task_base,
		[{
			"name": lib.task_test_result_name,
			"value": {"result": "SKIPPED"},
		}],
	)

	attestations := [
		lib_test.att_mock_helper_ref(
			lib.task_test_result_name,
			{"result": "SKIPPED"}, "skipped_1", _bundle,
		),
		tekton_test.slsav1_attestation([slsav1_task]),
	]
	assertions.assert_equal_results(test.deny, {
		{
			"code": "test.no_skipped_tests",
			"msg": "The Task \"skipped_1\" from the build Pipeline reports a test was skipped",
			"term": "skipped_1",
		},
		{
			"code": "test.no_skipped_tests",
			"msg": "The Task \"skipped_2\" from the build Pipeline reports a test was skipped",
			"term": "skipped_2",
		},
	}) with input.attestations as attestations
}

test_warning_is_warning if {
	_task_base := tekton_test.slsav1_task("warning_2")
	slsav1_task = tekton_test.with_results(
		_task_base,
		[{
			"name": lib.task_test_result_name,
			"value": {"result": "WARNING"},
		}],
	)

	attestations := [
		lib_test.att_mock_helper_ref(
			lib.task_test_result_name,
			{"result": "WARNING"}, "warning_1", _bundle,
		),
		tekton_test.slsav1_attestation([slsav1_task]),
	]
	assertions.assert_equal_results(test.warn, {
		{
			"code": "test.no_test_warnings",
			"msg": "The Task \"warning_1\" from the build Pipeline reports a test contains warnings",
			"term": "warning_1",
		},
		{
			"code": "test.no_test_warnings",
			"msg": "The Task \"warning_2\" from the build Pipeline reports a test contains warnings",
			"term": "warning_2",
		},
	}) with input.attestations as attestations
}

# regal ignore:rule-length
test_mixed_statuses if {
	_task_base_20 := tekton_test.slsav1_task("success_20")
	success_20 = tekton_test.with_results(_task_base_20, [{
		"name": lib.task_test_result_name,
		"value": {"result": "SUCCESS"},
	}])

	_task_base_failure_20 := tekton_test.slsav1_task("failure_20")
	failure_20 = tekton_test.with_results(_task_base_failure_20, [{
		"name": lib.task_test_result_name,
		"value": {"result": "FAILURE"},
	}])

	_task_base_error_20 := tekton_test.slsav1_task("error_20")
	error_20 = tekton_test.with_results(_task_base_error_20, [{
		"name": lib.task_test_result_name,
		"value": {"result": "ERROR"},
	}])

	_task_base_warning_20 := tekton_test.slsav1_task("warning_20")
	warning_20 = tekton_test.with_results(_task_base_warning_20, [{
		"name": lib.task_test_result_name,
		"value": {"result": "WARNING"},
	}])

	_task_base_skipped_20 := tekton_test.slsav1_task("skipped_20")
	skipped_20 = tekton_test.with_results(_task_base_skipped_20, [{
		"name": lib.task_test_result_name,
		"value": {"result": "SKIPPED"},
	}])

	v02_att_error_1 := lib_test.att_mock_helper_ref(lib.task_test_result_name, {"result": "ERROR"}, "error_1", _bundle)

	# regal ignore:line-length
	v02_att_success_1 := lib_test.att_mock_helper_ref(lib.task_test_result_name, {"result": "SUCCESS"}, "success_1", _bundle)

	# regal ignore:line-length
	v02_att_failure_1 := lib_test.att_mock_helper_ref(lib.task_test_result_name, {"result": "FAILURE"}, "failure_1", _bundle)

	# regal ignore:line-length
	v02_att_skipped_1 := lib_test.att_mock_helper_ref(lib.task_test_result_name, {"result": "SKIPPED"}, "skipped_1", _bundle)

	# regal ignore:line-length
	v02_att_failure_2 := lib_test.att_mock_helper_ref(lib.task_test_result_name, {"result": "FAILURE"}, "failure_2", _bundle)

	# regal ignore:line-length
	v02_att_skipped_2 := lib_test.att_mock_helper_ref(lib.task_test_result_name, {"result": "SKIPPED"}, "skipped_2", _bundle)

	# regal ignore:line-length
	v02_att_warning_1 := lib_test.att_mock_helper_ref(lib.task_test_result_name, {"result": "WARNING"}, "warning_1", _bundle)
	v02_att_error_2 := lib_test.att_mock_helper_ref(lib.task_test_result_name, {"result": "ERROR"}, "error_2", _bundle)

	# regal ignore:line-length
	v02_att_warning_2 := lib_test.att_mock_helper_ref(lib.task_test_result_name, {"result": "WARNING"}, "warning_2", _bundle)

	v02_tasks := [
		v02_att_error_1.statement.predicate.buildConfig.tasks[0],
		v02_att_success_1.statement.predicate.buildConfig.tasks[0],
		v02_att_failure_1.statement.predicate.buildConfig.tasks[0],
		v02_att_skipped_1.statement.predicate.buildConfig.tasks[0],
		v02_att_failure_2.statement.predicate.buildConfig.tasks[0],
		v02_att_skipped_2.statement.predicate.buildConfig.tasks[0],
		v02_att_warning_1.statement.predicate.buildConfig.tasks[0],
		v02_att_error_2.statement.predicate.buildConfig.tasks[0],
		v02_att_warning_2.statement.predicate.buildConfig.tasks[0],
	]
	v02_attestation := {"statement": {
		"predicateType": "https://slsa.dev/provenance/v0.2",
		"predicate": {
			"buildType": lib.tekton_pipeline_run,
			"buildConfig": {"tasks": v02_tasks},
		},
	}}

	v1_tasks := [success_20, failure_20, error_20, warning_20, skipped_20]
	v1_attestation := tekton_test.slsav1_attestation(v1_tasks)

	attestations := [v02_attestation, v1_attestation]

	assertions.assert_equal_results(test.deny, {
		{
			"code": "test.no_erred_tests",
			"msg": "The Task \"error_1\" from the build Pipeline reports a test erred",
			"term": "error_1",
		},
		{
			"code": "test.no_erred_tests",
			"msg": "The Task \"error_2\" from the build Pipeline reports a test erred",
			"term": "error_2",
		},
		{
			"code": "test.no_failed_tests",
			"msg": "The Task \"failure_1\" from the build Pipeline reports a failed test",
			"term": "failure_1",
		},
		{
			"code": "test.no_failed_tests",
			"msg": "The Task \"failure_2\" from the build Pipeline reports a failed test",
			"term": "failure_2",
		},
		{
			"code": "test.no_failed_tests",
			"msg": "The Task \"failure_20\" from the build Pipeline reports a failed test",
			"term": "failure_20",
		},
		{
			"code": "test.no_erred_tests",
			"msg": "The Task \"error_20\" from the build Pipeline reports a test erred",
			"term": "error_20",
		},
		{
			"code": "test.no_skipped_tests",
			"msg": "The Task \"skipped_1\" from the build Pipeline reports a test was skipped",
			"term": "skipped_1",
		},
		{
			"code": "test.no_skipped_tests",
			"msg": "The Task \"skipped_2\" from the build Pipeline reports a test was skipped",
			"term": "skipped_2",
		},
		{
			"code": "test.no_skipped_tests",
			"msg": "The Task \"skipped_20\" from the build Pipeline reports a test was skipped",
			"term": "skipped_20",
		},
	}) with input.attestations as attestations

	assertions.assert_equal_results(test.warn, {
		{
			"code": "test.no_test_warnings",
			"msg": "The Task \"warning_1\" from the build Pipeline reports a test contains warnings",
			"term": "warning_1",
		},
		{
			"code": "test.no_test_warnings",
			"msg": "The Task \"warning_2\" from the build Pipeline reports a test contains warnings",
			"term": "warning_2",
		},
		{
			"code": "test.no_test_warnings",
			"msg": "The Task \"warning_20\" from the build Pipeline reports a test contains warnings",
			"term": "warning_20",
		},
	}) with input.attestations as attestations
}

test_unsupported_test_result if {
	v02_att_error_1 := lib_test.att_mock_helper_ref(lib.task_test_result_name, {"result": "EROR"}, "error_1", _bundle)

	# regal ignore:line-length
	v02_att_success_1 := lib_test.att_mock_helper_ref(lib.task_test_result_name, {"result": "SUCESS"}, "success_1", _bundle)
	v02_att_failure_1 := lib_test.att_mock_helper_ref(lib.task_test_result_name, {"result": "FAIL"}, "failure_1", _bundle)

	# regal ignore:line-length
	v02_att_skipped_1 := lib_test.att_mock_helper_ref(lib.task_test_result_name, {"result": "SKIPED"}, "skipped_1", _bundle)

	v02_tasks := [
		v02_att_error_1.statement.predicate.buildConfig.tasks[0],
		v02_att_success_1.statement.predicate.buildConfig.tasks[0],
		v02_att_failure_1.statement.predicate.buildConfig.tasks[0],
		v02_att_skipped_1.statement.predicate.buildConfig.tasks[0],
	]
	v02_attestation := {"statement": {
		"predicateType": "https://slsa.dev/provenance/v0.2",
		"predicate": {
			"buildType": lib.tekton_pipeline_run,
			"buildConfig": {"tasks": v02_tasks},
		},
	}}

	_task_base := tekton_test.slsav1_task("skipped_20")
	slsav1_task = tekton_test.with_results(
		_task_base,
		[{
			"name": lib.task_test_result_name,
			"value": {"result": "SKIPED"},
		}],
	)
	v1_attestation := tekton_test.slsav1_attestation([slsav1_task])

	attestations := [v02_attestation, v1_attestation]

	assertions.assert_equal_results(test.deny, {
		{
			"code": "test.test_results_known",
			"msg": "The Task \"error_1\" from the build Pipeline has an unsupported test result \"EROR\"",
			"term": "error_1",
		},
		{
			"code": "test.test_results_known",
			"msg": "The Task \"failure_1\" from the build Pipeline has an unsupported test result \"FAIL\"",
			"term": "failure_1",
		},
		{
			"code": "test.test_results_known",
			"msg": "The Task \"skipped_1\" from the build Pipeline has an unsupported test result \"SKIPED\"",
			"term": "skipped_1",
		},
		{
			"code": "test.test_results_known",
			"msg": "The Task \"success_1\" from the build Pipeline has an unsupported test result \"SUCESS\"",
			"term": "success_1",
		},
		{
			"code": "test.test_results_known",
			"msg": "The Task \"skipped_20\" from the build Pipeline has an unsupported test result \"SKIPED\"",
			"term": "skipped_20",
		},
	}) with input.attestations as attestations
}

test_missing_wrong_attestation_type if {
	pr := lib_test.att_mock_helper_ref("some-result", {"result": "value"}, "task1", _bundle)
	tr := object.union(pr, {"statement": {"predicate": {"buildType": lib.tekton_task_run}}})

	_task_base := tekton_test.slsav1_task("skipped_20")
	slsav1_task = tekton_test.with_results(
		_task_base,
		[{"name": lib.task_test_result_name, "value": {"result": "SKIPED"}}],
	)

	pr_slsav1 := tekton_test.slsav1_attestation([slsav1_task])
	tr_slsav1 := object.union(
		pr_slsav1,
		{"statement": {"predicate": {"buildDefinition": {"buildType": lib.tekton_task_run}}}},
	)

	assertions.assert_empty(test.deny) with input.attestations as [tr, tr_slsav1]
}

test_wrong_attestation_type if {
	pr := lib_test.att_mock_helper_ref(lib.task_test_result_name, {"result": "ERROR"}, "errored_1", _bundle)
	tr := object.union(pr, {"statement": {"predicate": {"buildType": lib.tekton_task_run}}})

	_task_base := tekton_test.slsav1_task("skipped_20")
	slsav1_task = tekton_test.with_results(
		_task_base,
		[{"name": lib.task_test_result_name, "value": {"result": "ERROR"}}],
	)

	pr_slsav1 := tekton_test.slsav1_attestation([slsav1_task])
	tr_slsav1 := object.union(
		pr_slsav1,
		{"statement": {"predicate": {"buildDefinition": {"buildType": lib.tekton_task_run}}}},
	)
	assertions.assert_empty(test.deny) with input.attestations as [tr, tr_slsav1]
}

test_all_image_processed if {
	# regal ignore:line-length
	digests_processed := {"image": {"digests": ["sha256:4e388ab32b10dc8dbc7e28144f552830adc74787c1e2c0824032078a79f227fb"]}}
	pipeline_run := lib_test.att_mock_helper_ref("IMAGES_PROCESSED", digests_processed, "success_23", _bundle)
	attestations := [
		pipeline_run,
		lib_test.att_mock_helper_ref(lib.task_test_result_name, {"result": "SUCCESS"}, "errored_1", _bundle),
	]

	assertions.assert_empty(test.deny) with input.attestations as attestations
		with input.image.ref as _bundle
}

test_all_images_not_processed if {
	# Combine both results into a single v0.2 attestation since lib.pipelinerun_attestations
	# only returns the latest attestation per type
	digests_processed := {"image": {"digests": ["sha256:0409d19e5700000000000000000000000000000000000000000000409d19e57"]}}
	attestation := json.patch(
		lib_test.att_mock_helper_ref("IMAGES_PROCESSED", digests_processed, "success_23", _bundle),
		[{
			"op": "add",
			"path": "/statement/predicate/buildConfig/tasks/0/results/-",
			"value": {
				"name": lib.task_test_result_name,
				"value": json.marshal({"result": "SUCCESS"}),
			},
		}],
	)

	assertions.assert_equal_results(test.deny, {{
		"code": "test.test_all_images",
		# regal ignore:line-length
		"msg": "Test 'success_23' did not process image with digest 'sha256:4e388ab32b10dc8dbc7e28144f552830adc74787c1e2c0824032078a79f227fb'.",
		"term": "success_23",
	}}) with input.attestations as [attestation]
		with input.image.ref as _bundle
}

test_all_images_matrix_tasks if {
	# Matrix task scenario: same task name and bundle but different digests processed by each instance
	digests_task1 := {"image": {"digests": ["sha256:4e388ab32b10dc8dbc7e28144f552830adc74787c1e2c0824032078a79f227fb"]}}
	digests_task2 := {"image": {"digests": ["sha256:07e4d19e5700000000000000000000000000000000000000000007e4d19e57"]}}

	matrix_task1 := lib_test.att_mock_helper_ref("IMAGES_PROCESSED", digests_task1, "matrix-test", _bundle)
	matrix_task2 := lib_test.att_mock_helper_ref("IMAGES_PROCESSED", digests_task2, "matrix-test", _bundle)

	attestations := [
		matrix_task1,
		matrix_task2,
		lib_test.att_mock_helper_ref(lib.task_test_result_name, {"result": "SUCCESS"}, "matrix-test", _bundle),
	]

	# Should pass because the grouped results combine digests from both matrix task instances
	assertions.assert_empty(test.deny) with input.attestations as attestations
		with input.image.ref as _bundle
}

test_rule_data_provided if {
	d := {
		"supported_tests_results": [
			# Wrong type
			1,
			# Duplicated items
			"SUCCESS",
			"SUCCESS",
		],
		"failed_tests_results": [1],
		"erred_tests_results": [1],
		"skipped_tests_results": [1],
		"warned_tests_results": [1],
		"informative_tests": [
			# Wrong type
			1,
			# Duplicated items
			"SUCCESS",
			"SUCCESS",
		],
	}

	expected := {
		{
			"code": "test.rule_data_provided",
			# regal ignore:line-length
			"msg": `Rule data erred_tests_results has unexpected format: 0: 0 must be one of the following: "SUCCESS", "FAILURE", "WARNING", "SKIPPED", "ERROR"`,
			"severity": "failure",
		},
		{
			"code": "test.rule_data_provided",
			# regal ignore:line-length
			"msg": `Rule data failed_tests_results has unexpected format: 0: 0 must be one of the following: "SUCCESS", "FAILURE", "WARNING", "SKIPPED", "ERROR"`,
			"severity": "failure",
		},
		{
			"code": "test.rule_data_provided",
			"msg": "Rule data informative_tests has unexpected format: (Root): array items[1,2] must be unique",
			"severity": "failure",
		},
		{
			"code": "test.rule_data_provided",
			"msg": "Rule data informative_tests has unexpected format: 0: Invalid type. Expected: string, given: integer",
			"severity": "failure",
		},
		{
			"code": "test.rule_data_provided",
			# regal ignore:line-length
			"msg": `Rule data skipped_tests_results has unexpected format: 0: 0 must be one of the following: "SUCCESS", "FAILURE", "WARNING", "SKIPPED", "ERROR"`,
			"severity": "failure",
		},
		{
			"code": "test.rule_data_provided",
			"msg": "Rule data supported_tests_results has unexpected format: (Root): array items[1,2] must be unique",
			"severity": "failure",
		},
		{
			"code": "test.rule_data_provided",
			# regal ignore:line-length
			"msg": `Rule data supported_tests_results has unexpected format: 0: 0 must be one of the following: "SUCCESS", "FAILURE", "WARNING", "SKIPPED", "ERROR"`,
			"severity": "failure",
		},
		{
			"code": "test.rule_data_provided",
			# regal ignore:line-length
			"msg": `Rule data warned_tests_results has unexpected format: 0: 0 must be one of the following: "SUCCESS", "FAILURE", "WARNING", "SKIPPED", "ERROR"`,
			"severity": "failure",
		},
	}

	assertions.assert_equal_results(test.deny, _with_v2_twins(expected)) with data.rule_data as d
}

# RA26-TEST-RULE-DATA-SCALAR-001 and TEST-RULE-DATA-SCALAR-SHAPE: a present
# but scalar value for any of the six test rule data keys must produce a
# format rejection from the v2 rule instead of silently skipping the check.
# The legacy rule_data_provided is untouched: a builtin error in its schema
# validation still suppresses its result, which is the gap rule_data_provided_v2
# closes. Each control keeps the adverse status and omits result counts so a
# positive-count branch cannot mask the lost status-membership branch.
test_rule_data_provided_v2_scalar_rejected if {
	assertions.assert_equal_results(test.deny, _v2_format_error("failed_tests_results")) with input.attestations as _single_status_attestations("FAILURE", "failed_1")
		with data.rule_data as {"failed_tests_results": 1}

	assertions.assert_equal_results(test.deny, _v2_format_error("warned_tests_results")) with input.attestations as _single_status_attestations("WARNING", "warning_1")
		with data.rule_data as {"warned_tests_results": 1}
	assertions.assert_empty(test.warn) with input.attestations as _single_status_attestations("WARNING", "warning_1")
		with data.rule_data as {"warned_tests_results": 1}

	assertions.assert_equal_results(test.deny, _v2_format_error("erred_tests_results")) with input.attestations as _single_status_attestations("ERROR", "errored_1")
		with data.rule_data as {"erred_tests_results": 1}

	assertions.assert_equal_results(test.deny, _v2_format_error("skipped_tests_results")) with input.attestations as _single_status_attestations("SKIPPED", "skipped_1")
		with data.rule_data as {"skipped_tests_results": 1}

	# A scalar informative list cannot prove a failed test informative, so the
	# failure consumer fires alongside the v2 rejection.
	expected_informative := _v2_format_error("informative_tests") | {{
		"code": "test.no_failed_tests",
		"msg": "The Task \"failed_1\" from the build Pipeline reports a failed test",
		"term": "failed_1",
	}}
	assertions.assert_equal_results(test.deny, expected_informative) with input.attestations as _single_status_attestations("FAILURE", "failed_1")
		with data.rule_data as {"informative_tests": 1}
	assertions.assert_empty(test.warn) with input.attestations as _single_status_attestations("FAILURE", "failed_1")
		with data.rule_data as {"informative_tests": 1}

	# With a scalar supported list no result is provably supported, so the
	# unsupported-result consumer fires alongside the v2 rejection. A SUCCESS
	# test keeps the other status consumers out of the picture.
	expected_supported := _v2_format_error("supported_tests_results") | {{
		"code": "test.test_results_known",
		"msg": "The Task \"success_1\" from the build Pipeline has an unsupported test result \"SUCCESS\"",
		"term": "success_1",
	}}
	assertions.assert_equal_results(test.deny, expected_supported) with input.attestations as _single_status_attestations("SUCCESS", "success_1")
		with data.rule_data as {"supported_tests_results": 1}
}

# Valid rule data still reaches the adverse consumers: matching status lists
# deny (or warn), and nonmatching or explicitly empty lists do not.
test_rule_data_provided_v2_valid_data_reaches_consumers if {
	d := {
		"supported_tests_results": ["SUCCESS", "FAILURE", "WARNING", "SKIPPED", "ERROR"],
		"failed_tests_results": ["FAILURE"],
		"erred_tests_results": ["ERROR"],
		"skipped_tests_results": ["SKIPPED"],
		"warned_tests_results": ["WARNING"],
		"informative_tests": [],
	}

	assertions.assert_equal_results(test.deny, {{
		"code": "test.no_failed_tests",
		"msg": "The Task \"failed_1\" from the build Pipeline reports a failed test",
		"term": "failed_1",
	}}) with input.attestations as _single_status_attestations("FAILURE", "failed_1")
		with data.rule_data as d

	# A nonmatching list leaves the failure test accepted.
	assertions.assert_empty(test.deny) with input.attestations as _single_status_attestations("FAILURE", "failed_1")
		with data.rule_data as object.union(d, {"failed_tests_results": ["ERROR"]})

	# An explicit empty list is schema-valid and disables the failure check.
	assertions.assert_empty(test.deny) with input.attestations as _single_status_attestations("FAILURE", "failed_1")
		with data.rule_data as object.union(d, {"failed_tests_results": []})

	assertions.assert_equal_results(test.deny, {{
		"code": "test.no_erred_tests",
		"msg": "The Task \"errored_1\" from the build Pipeline reports a test erred",
		"term": "errored_1",
	}}) with input.attestations as _single_status_attestations("ERROR", "errored_1")
		with data.rule_data as d

	assertions.assert_equal_results(test.deny, {{
		"code": "test.no_skipped_tests",
		"msg": "The Task \"skipped_1\" from the build Pipeline reports a test was skipped",
		"term": "skipped_1",
	}}) with input.attestations as _single_status_attestations("SKIPPED", "skipped_1")
		with data.rule_data as d

	assertions.assert_equal_results(test.warn, {{
		"code": "test.no_test_warnings",
		"msg": "The Task \"warning_1\" from the build Pipeline reports a test contains warnings",
		"term": "warning_1",
	}}) with input.attestations as _single_status_attestations("WARNING", "warning_1")
		with data.rule_data as d
}

# A malformed high-priority override must be rejected rather than silently
# falling back to valid lower-priority data.
test_rule_data_provided_v2_precedence if {
	assertions.assert_equal_results(test.deny, _v2_format_error("failed_tests_results")) with input.attestations as _single_status_attestations("FAILURE", "failed_1")
		with data.rule_data_custom as {"failed_tests_results": 1}
		with data.rule_data as {"failed_tests_results": ["FAILURE"]}
}

# Shape controls locking in the current behavior for the remaining root types:
# a JSON-text string is rejected only by the v2 rule, while null and
# wrong-container values are rejected by both rules.
test_rule_data_provided_v2_root_type_shapes if {
	expected_string := {{
		"code": "test.rule_data_provided_v2",
		"msg": "Rule data failed_tests_results has unexpected format: (Root): Invalid type. Expected: array, given: string",
		"severity": "failure",
	}}

	# A string containing JSON text for a valid array is not a native array...
	assertions.assert_equal_results(test.deny, expected_string) with input.attestations as _single_status_attestations("FAILURE", "failed_1")
		with data.rule_data as {"failed_tests_results": "[]"}

	# ... unlike a native empty array, which is schema-valid and disables the check.
	assertions.assert_empty(test.deny) with input.attestations as _single_status_attestations("FAILURE", "failed_1")
		with data.rule_data as {"failed_tests_results": []}

	expected_null := _with_v2_twins({{
		"code": "test.rule_data_provided",
		"msg": "Rule data failed_tests_results has unexpected format: Provided empty document for schema validation",
		"severity": "failure",
	}})
	assertions.assert_equal_results(test.deny, expected_null) with input.attestations as _single_status_attestations("FAILURE", "failed_1")
		with data.rule_data as {"failed_tests_results": null}

	expected_object := _with_v2_twins({{
		"code": "test.rule_data_provided",
		"msg": "Rule data failed_tests_results has unexpected format: (Root): Invalid type. Expected: array, given: object",
		"severity": "failure",
	}})
	assertions.assert_equal_results(test.deny, expected_object) with input.attestations as _single_status_attestations("FAILURE", "failed_1")
		with data.rule_data as {"failed_tests_results": {}}
}

test_results_and_counts if {
	_task_base_1 := tekton_test.slsav1_task("task1")
	task1 = tekton_test.with_results(
		_task_base_1,
		[{
			"name": lib.task_test_result_name,
			"value": {"result": "ERROR", "failures": 1, "warnings": 2, "successes": 3},
		}],
	)

	_task_base_2 := tekton_test.slsav1_task("task2")
	task2 = tekton_test.with_results(
		_task_base_2,
		[{
			"name": lib.task_test_result_name,
			"value": {"result": "FAILURE", "failures": 1, "warnings": 0, "successes": 3},
		}],
	)

	_task_base_3 := tekton_test.slsav1_task("task3")
	task3 = tekton_test.with_results(
		_task_base_3,
		[{
			"name": lib.task_test_result_name,
			"value": {"result": "SUCCESS", "failures": 0, "warnings": 2, "successes": 3},
		}],
	)

	attestations := [tekton_test.slsav1_attestation([task1, task2, task3])]
	assertions.assert_equal_results(test.deny, {
		{
			"code": "test.no_erred_tests",
			"msg": `The Task "task1" from the build Pipeline reports a test erred`,
			"term": "task1",
		},
		{
			"code": "test.no_failed_tests",
			"msg": `The Task "task1" from the build Pipeline reports a failed test`,
			"term": "task1",
		},
		{
			"code": "test.no_failed_tests",
			"msg": `The Task "task2" from the build Pipeline reports a failed test`,
			"term": "task2",
		},
	}) with input.attestations as attestations
	assertions.assert_equal_results(test.warn, {
		{
			"code": "test.no_test_warnings",
			"msg": `The Task "task1" from the build Pipeline reports a test contains warnings`,
			"term": "task1",
		},
		{
			"code": "test.no_test_warnings",
			"msg": `The Task "task3" from the build Pipeline reports a test contains warnings`,
			"term": "task3",
		},
	}) with input.attestations as attestations
}

_bundle := "registry.img/spam@sha256:4e388ab32b10dc8dbc7e28144f552830adc74787c1e2c0824032078a79f227fb"

# A single SLSA v1 attestation with one TEST_OUTPUT task result carrying the
# given status and no result counts, so only status membership can trigger the
# status consumers.
_single_status_attestations(status, task_name) := [tekton_test.slsav1_attestation([tekton_test.with_results(tekton_test.slsav1_task(task_name), [{
	"name": lib.task_test_result_name,
	"value": {"result": status},
}])])]

_v2_format_error(key) := {{
	"code": "test.rule_data_provided_v2",
	"msg": sprintf("Rule data %s has unexpected format: (Root): Invalid type. Expected: array, given: integer", [key]),
	"severity": "failure",
}}

# Container-level format issues fire on both the legacy and v2 rules with
# identical messages; only the code differs by the "_v2" suffix.
_with_v2_twins(results) := twins if {
	v2 := {object.union(r, {"code": sprintf("%s_v2", [r.code])}) | some r in results}
	twins := results | v2
}

# --- Test-result attestation mock infrastructure ---

_image_ref := "registry.io/repo/image@sha256:abc123"

_statement_digest := "sha256:stmt000000000000000000000000000000000000000000000000000000000001"

_bundle_ref := "quay.io/konflux-ci/tekton-catalog/task-verify@sha256:task00000000000000000000000000000000000000000000000000000000001"

_trusted_task_rules := {"trusted_task_rules": {"allow": {"Trusted tasks": [{"pattern": "oci://quay.io/konflux-ci/tekton-catalog/*"}]}}}

_referrer := {
	"mediaType": "application/vnd.oci.image.manifest.v1+json",
	"size": 100,
	"digest": _statement_digest,
	"artifactType": "application/vnd.in-toto+json",
	"ref": sprintf("registry.io/repo/image@%s", [_statement_digest]),
}

_mock_referrers(_) := [_referrer]

_mock_no_referrers(_) := []

_mock_verify_fail(_, _) := {"success": false, "errors": ["bad sig"], "attestations": []}

_slsa_v1_task := {
	"name": "pipelineTask",
	"content": base64.encode(json.marshal({
		"metadata": {"labels": {
			"tekton.dev/task": "verify-task",
			"tekton.dev/pipelineTask": "verify-task",
		}},
		"spec": {"taskRef": {
			"resolver": "bundles",
			"params": [
				{"name": "name", "value": "verify-task"},
				{"name": "bundle", "value": _bundle_ref},
				{"name": "kind", "value": "task"},
			],
		}},
		"status": {
			"results": [{"name": "TEST_OUTPUT", "value": "{}"}],
			"steps": [{"name": "step1"}],
		},
	})),
}

_parse_digest(digest_str) := {algorithm: value} if {
	parts := split(digest_str, ":")
	algorithm := parts[0]
	value := parts[1]
}

_slsa_v1_provenance := {
	"statement": {
		"predicateType": "https://slsa.dev/provenance/v1",
		"subject": [{"name": "statement", "digest": _parse_digest(_statement_digest)}],
		"predicate": {"buildDefinition": {
			"buildType": "https://tekton.dev/chains/v2/slsa-tekton",
			"resolvedDependencies": [_slsa_v1_task],
		}},
	},
	"signatures": [{"keyid": "", "certificate": ""}],
}

_mock_verify_success(_, _) := {
	"success": true,
	"errors": [],
	"attestations": [_slsa_v1_provenance],
}

_mock_manifests(_) := {_bundle_ref: {"annotations": {"org.opencontainers.image.version": "1.0"}}}

_layer_digest := "sha256:1a0e000000000000000000000000000000000000000000000000000000000001"

_mock_image_manifest(_) := {"layers": [{"digest": _layer_digest}]}

_mock_parsed_blob_passed(ref) := json.unmarshal(_mock_blob_passed(ref))

_mock_blob_passed(_) := json.marshal({
	"_type": "https://in-toto.io/Statement/v1",
	"predicateType": "https://in-toto.io/attestation/test-result/v0.1",
	"subject": [{"name": "registry.io/repo/image", "digest": {"sha256": "abc123"}}],
	"predicate": {
		"result": "PASSED",
		"configuration": [{"name": "clair-scan"}],
		"successes": 1,
		"failures": 0,
		"warnings": 0,
	},
})

# test_data_found skipped when test-result attestations exist via OCI referrers
test_data_found_skips_attestations if {
	_task_base := tekton_test.slsav1_task("task1")
	slsav1_task = tekton_test.with_results(
		_task_base,
		[{"name": "NOT_TEST_OUTPUT", "type": "string", "value": {}}],
	)

	attestations := [
		lib_test.att_mock_helper_ref("NOT_TEST_OUTPUT", {}, "task1", _bundle),
		tekton_test.slsav1_attestation([slsav1_task]),
	]

	# No TEST_OUTPUT in pipeline, but test-result attestations exist — no denial
	assertions.assert_empty(test.deny) with input.attestations as attestations
		with input.image.ref as _image_ref
		with ec.oci.image_referrers as _mock_referrers
		with ec.sigstore.verify_attestation as _mock_verify_success
		with ec.oci.blob as _mock_blob_passed
		with ec.oci.parsed_blob as _mock_parsed_blob_passed
		with ec.oci.image_manifest as _mock_image_manifest
		with ec.oci.image_manifests as _mock_manifests
		with data.rule_data.trusted_task_rules as _trusted_task_rules.trusted_task_rules
		with data.rule_data.trusted_task_rules_enabled as true
}

# test_data_found fires when neither TEST_OUTPUT nor test-result attestations exist
test_data_found_denies_no_data if {
	_task_base := tekton_test.slsav1_task("task1")
	slsav1_task = tekton_test.with_results(
		_task_base,
		[{"name": "NOT_TEST_OUTPUT", "type": "string", "value": {}}],
	)

	attestations := [
		lib_test.att_mock_helper_ref("NOT_TEST_OUTPUT", {}, "task1", _bundle),
		tekton_test.slsav1_attestation([slsav1_task]),
	]

	# No TEST_OUTPUT and no test-result attestations — denial fires
	assertions.assert_equal_results(test.deny, {{
		"code": "test.test_data_found",
		"msg": "No test data found",
	}}) with input.attestations as attestations
		with input.image.ref as _image_ref
		with ec.oci.image_referrers as _mock_no_referrers
}

# test_data_found fires when attestations exist but fail verification
test_data_found_denies_unverified if {
	_task_base := tekton_test.slsav1_task("task1")
	slsav1_task = tekton_test.with_results(
		_task_base,
		[{"name": "NOT_TEST_OUTPUT", "type": "string", "value": {}}],
	)

	attestations := [
		lib_test.att_mock_helper_ref("NOT_TEST_OUTPUT", {}, "task1", _bundle),
		tekton_test.slsav1_attestation([slsav1_task]),
	]

	# Referrers exist but verification fails — denial must still fire
	assertions.assert_equal_results(test.deny, {{
		"code": "test.test_data_found",
		"msg": "No test data found",
	}}) with input.attestations as attestations
		with input.image.ref as _image_ref
		with ec.oci.image_referrers as _mock_referrers
		with ec.sigstore.verify_attestation as _mock_verify_fail
}

# test_data_found skipped when both TEST_OUTPUT and test-result attestations exist
test_data_found_skips_both if {
	_task_base := tekton_test.slsav1_task("task1")
	slsav1_task = tekton_test.with_results(
		_task_base,
		[{
			"name": lib.task_test_result_name,
			"value": {"result": "SUCCESS"},
		}],
	)

	attestations := [
		lib_test.att_mock_helper_ref(lib.task_test_result_name, {"result": "SUCCESS"}, "task1", _bundle),
		tekton_test.slsav1_attestation([slsav1_task]),
	]

	# Both exist — no denial
	assertions.assert_empty(test.deny) with input.attestations as attestations
		with input.image.ref as _image_ref
		with ec.oci.image_referrers as _mock_referrers
		with ec.sigstore.verify_attestation as _mock_verify_success
		with ec.oci.blob as _mock_blob_passed
		with ec.oci.parsed_blob as _mock_parsed_blob_passed
		with ec.oci.image_manifest as _mock_image_manifest
		with ec.oci.image_manifests as _mock_manifests
		with data.rule_data.trusted_task_rules as _trusted_task_rules.trusted_task_rules
		with data.rule_data.trusted_task_rules_enabled as true
}
