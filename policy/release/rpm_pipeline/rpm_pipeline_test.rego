package rpm_pipeline_test

import rego.v1

import data.lib
import data.lib.assertions
import data.lib.tekton
import data.lib.tekton_test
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
			"code": "rpm_pipeline.pipeline_permitted_v2",
			"msg": "Task \"build\" has no matching permitted RPM pipeline (pipeline: not_allowed; allowed pipelines: foobar)",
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
		successor := {r | some r in results; r.code == "rpm_pipeline.pipeline_permitted_v2"}
		count(successor) == 1
		every result in successor {
			contains(result.msg, "malformed rule data")
			result.effective_on == "2027-03-15T00:00:00Z"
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

test_ec2239_pipeline_without_v02_pipeline_task_name if {
	_assert_pipeline_without_task_name(0)
	_assert_pipeline_without_task_name_controls(0)
}

test_ec2239_pipeline_without_v1_pipeline_task_label if {
	_assert_pipeline_without_task_name(1)
	_assert_pipeline_without_task_name_controls(1)
}

_assert_pipeline_without_task_name(format) if {
	every allowed in ["good", null, {}, [1]] {
		results := _pipeline_results_without_task_name(allowed, format)
		count(results) == 1
		every result in results {
			result.code == "rpm_pipeline.pipeline_permitted_v2"
			startswith(result.msg, "Task \"init\" has no matching permitted RPM pipeline (pipeline: not_allowed;")
			contains(result.msg, "malformed rule data")
			result.effective_on == "2027-03-15T00:00:00Z"
		}
	}
}

_assert_pipeline_without_task_name_controls(format) if {
	assertions.assert_equal_results(
		{{
			"code": "rpm_pipeline.pipeline_permitted_v2",
			"msg": "Task \"init\" has no matching permitted RPM pipeline (pipeline: not_allowed; allowed pipelines: good)",
		}},
		_pipeline_results_without_task_name(["good"], format),
	)
	assertions.assert_empty(_pipeline_results_without_task_name(["not_allowed"], format))
}

_pipeline_results_without_task_name(allowed, format) := results if {
	task_v02 := object.remove(_invalid_pipeline_task, ["name"])
	att_v02 := {"statement": {
		"predicateType": "https://slsa.dev/provenance/v0.2",
		"predicate": {"buildType": lib.tekton_pipeline_run, "buildConfig": {"tasks": [task_v02]}},
	}}
	task_v1_with_labels := tekton_test.with_labels(tekton_test.slsav1_task("init"), {"build.appstudio.redhat.com/pipeline": "not_allowed"})
	task_v1 := json.remove(task_v1_with_labels, ["/metadata/labels/tekton.dev~1pipelineTask"])
	att := [att_v02, tekton_test.slsav1_attestation([task_v1])][format]

	# Removing the diagnostic name must leave the selected task and pipeline visible.
	tasks := tekton.tasks(att)
	count(tasks) == 1
	every task in tasks {
		tekton.task_labels(task)["build.appstudio.redhat.com/pipeline"] == "not_allowed"
		not tekton.pipeline_task_name(task)
	}
	results := rpm_pipeline.deny with input.attestations as [att] # regal ignore:with-outside-test-context
		with data.rule_data.allowed_rpm_build_pipelines as allowed # regal ignore:with-outside-test-context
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
