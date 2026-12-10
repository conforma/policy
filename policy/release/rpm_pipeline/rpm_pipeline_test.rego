package rpm_pipeline_test

import rego.v1

import data.lib
import data.lib.assertions
import data.rpm_pipeline

test_invalid_pipeline if {
	attestations := [{"statement": {
		"predicateType": "https://slsa.dev/provenance/v0.2",
		"predicate": {
			"buildType": lib.tekton_pipeline_run,
			"buildConfig": {"tasks": [_valid_pipeline_task, _invalid_pipeline_task]},
		},
	}}]

	expected := {
		{
			"code": "rpm_pipeline.invalid_pipeline",
			"msg": "Task \"build\" uses invalid pipleline not_allowed, which is not in the list of valid pipelines: foobar",
		},
		{
			"code": "rpm_pipeline.invalid_pipeline_v2",
			"msg": "Task \"build\" uses invalid pipleline not_allowed, which is not in the list of valid pipelines: foobar",
		},
	}
	assertions.assert_equal_results(expected, rpm_pipeline.deny) with data.rule_data.allowed_rpm_build_pipelines as ["foobar"]
		with input.attestations as attestations
}

test_valid_pipelines_met if {
	attestations := [{"statement": {
		"predicateType": "https://slsa.dev/provenance/v0.2",
		"predicate": {
			"buildType": lib.tekton_pipeline_run,
			"buildConfig": {"tasks": [_valid_pipeline_task, _valid_pipeline_task_2]},
		},
	}}]

	assertions.assert_empty(rpm_pipeline.deny) with data.rule_data.allowed_rpm_build_pipelines as ["foobar", "baz"]
		with input.attestations as attestations
}

_invalid_pipeline_task := {
	"name": "build",
	"status": "Succeeded",
	"ref": {"name": "init", "kind": "Task", "bundle": "quay.io/konflux-ci/tekton-catalog/task-init"},
	"invocation": {"environment": {"labels": {"build.appstudio.redhat.com/pipeline": "not_allowed"}}},
}

_valid_pipeline_task := {
	"name": "init",
	"status": "Succeeded",
	"ref": {"name": "init", "kind": "Task", "bundle": "quay.io/konflux-ci/tekton-catalog/task-init"},
	"invocation": {"environment": {"labels": {"build.appstudio.redhat.com/pipeline": "foobar"}}},
}

_valid_pipeline_task_2 := {
	"name": "get-rpm-sources",
	"status": "Succeeded",
	"ref": {"name": "init", "kind": "Task", "bundle": "quay.io/konflux-ci/tekton-catalog/task-init"},
	"invocation": {"environment": {"labels": {"build.appstudio.redhat.com/pipeline": "baz"}}},
}

test_ec2239_pipeline_data_shape_cannot_hide_selected_invalid_pipeline if {
	baseline := _pipeline_shape_results(["good"])
	count({r | some r in baseline; r.code == "rpm_pipeline.invalid_pipeline"}) == 1
	every allowed in ["good", null, {}, 1, [1], [{}], ["good", false]] {
		results := _pipeline_shape_results(allowed)
		successor := {r | some r in results; r.code == "rpm_pipeline.invalid_pipeline_v2"}
		count(successor) == 1
		every result in successor {
			contains(result.msg, "malformed rule data")
			result.effective_on == "2027-01-11T00:00:00Z"
		}
	}
}

test_ec2239_pipeline_valid_and_empty_list_controls if {
	assertions.assert_empty(_pipeline_shape_results(["not_allowed"]))
	count(_pipeline_shape_results([])) == 2
}

test_ec2239_pipeline_does_not_require_absent_label if {
	task := object.remove(_invalid_pipeline_task, ["invocation"])
	assertions.assert_empty(rpm_pipeline.deny) with lib.pipelinerun_attestations as [{"statement": {"predicate": {"buildConfig": {"tasks": [task]}}}}]
		with data.rule_data.allowed_rpm_build_pipelines as "good"
}

# Shared test helper: substitute fixtures without repeating mocks in each test.
_pipeline_shape_results(allowed) := results if {
	att := {"statement": {
		"predicateType": "https://slsa.dev/provenance/v0.2",
		"predicate": {"buildType": lib.tekton_pipeline_run, "buildConfig": {"tasks": [_invalid_pipeline_task]}},
	}}
	results := rpm_pipeline.deny with input.attestations as [att] # regal ignore:with-outside-test-context
		with data.rule_data.allowed_rpm_build_pipelines as allowed # regal ignore:with-outside-test-context
}
