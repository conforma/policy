#
# METADATA
# title: RPM Pipeline
# description: >-
#   This package provides rules for verifying the RPMs are built in an approved pipeline
#
package rpm_pipeline

import rego.v1

import data.lib
import data.lib.metadata
import data.lib.rule_data
import data.lib.tekton

_pipeline_key := "build.appstudio.redhat.com/pipeline"

_rule_data_key := "allowed_rpm_build_pipelines"

# METADATA
# title: Task version invalid_pipeline
# description: >-
#   The Tekton Task used specifies an invalid pipeline. The Task is annotated with
#   `build.appstudio.redhat.com/pipeline` annotation, which must be in the set of
#   `allowed_rpm_build_pipelines` in the rule data.
# custom:
#   short_name: invalid_pipeline
#   failure_msg: >-
#     Task %q uses invalid pipleline %s, which is not in the list of valid pipelines: %s
#   collections:
#   - redhat_rpms
#   - redhat_security
#   depends_on:
#   - tasks.pipeline_has_tasks
#
deny contains result if {
	some att in lib.pipelinerun_attestations
	some task in tekton.tasks(att)

	labels := tekton.task_labels(task)
	pipeline := labels[_pipeline_key]
	allowed_pipelines := rule_data.get(_rule_data_key)

	not pipeline in allowed_pipelines

	result := metadata.result_helper(
		rego.metadata.chain(),
		[tekton.pipeline_task_name(task), pipeline, concat(",", allowed_pipelines)],
	)
}

# METADATA
# title: Tasks use permitted RPM pipelines (v2)
# description: >-
#   Pipeline labels on selected build tasks are included in allowed_rpm_build_pipelines,
#   which is configured as an array of strings.
# custom:
#   short_name: pipeline_permitted_v2
#   failure_msg: >-
#     Task %q has no matching permitted RPM pipeline (pipeline: %v; allowed pipelines: %s)
#   effective_on: 2027-03-15T00:00:00Z
#   collections:
#   - redhat_rpms
#   - redhat_security
#   depends_on:
#   - tasks.pipeline_has_tasks
deny contains result if {
	some att in lib.pipelinerun_attestations
	some task in tekton.tasks(att)
	pipeline := tekton.task_labels(task)[_pipeline_key]
	_invalid_pipeline_v2(pipeline)
	result := metadata.result_helper(
		rego.metadata.chain(),
		[_task_display_name(task), pipeline, _allowed_pipeline_display],
	)
}

_task_display_name(task) := name if {
	name := tekton.pipeline_task_name(task)
} else := tekton.task_name(task)

_valid_pipeline_data if {
	allowed := rule_data.get(_rule_data_key)
	is_array(allowed)
	every name in allowed {
		is_string(name)
	}
}

_invalid_pipeline_v2(_) if {
	not _valid_pipeline_data
}

_invalid_pipeline_v2(pipeline) if {
	_valid_pipeline_data
	not pipeline in rule_data.get(_rule_data_key)
}

_allowed_pipeline_display := concat(",", rule_data.get(_rule_data_key)) if {
	_valid_pipeline_data
} else := sprintf("malformed rule data %s", [json.marshal(rule_data.get(_rule_data_key))])
