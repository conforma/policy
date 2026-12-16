#
# METADATA
# title: rpm-ostree Task
# description: >-
#   This package is responsible for verifying the rpm-ostree Tekton Task was executed with the
#   expected parameters.
#
package rpm_ostree_task

import rego.v1

import data.lib
import data.lib.json as j
import data.lib.metadata
import data.lib.rule_data
import data.lib.tekton

# METADATA
# title: Builder image parameter
# description: >-
#   Verify the BUILDER_IMAGE parameter of the rpm-ostree Task uses an image reference that is both
#   pinned to a digest and starts with a pre-defined list of prefixes. By default, the list of
#   prefixes is empty allowing any pinned image reference to be used. This is customizable via the
#   `allowed_rpm_ostree_builder_image_prefixes` rule data.
# custom:
#   short_name: builder_image_param
#   failure_msg: "%s"
#   solution: >-
#     Make sure the rpm-ostree Task uses a pinned image reference from a pre-approved location.
#   collections:
#   - redhat
#   - redhat_security
#   effective_on: 2024-03-20T00:00:00Z
#
deny contains result if {
	some error in builder_image_param_errors
	result := _with_effective_on(metadata.result_helper(rego.metadata.chain(), [error.msg]), error)
}

# METADATA
# title: Rule data
# description: >-
#   Verify the rule data used by this package, `allowed_rpm_ostree_builder_image_prefixes`, is in
#   the expected format.
# custom:
#   short_name: rule_data
#   failure_msg: "%s"
#   solution: >-
#     Make sure the `allowed_rpm_ostree_builder_image_prefixes` rule data is in the expected format
#     in the data source.
#   collections:
#   - redhat
#   - redhat_security
#
deny contains result if {
	some e in rule_data_errors
	result := metadata.result_helper_with_severity(rego.metadata.chain(), [e.message], e.severity)
}

# METADATA
# title: rpm-ostree tasks provide permitted pinned builder images (v2)
# description: >-
#   Each selected rpm-ostree Task provides a non-empty BUILDER_IMAGE string pinned to a digest,
#   and the image satisfies the configured prefix and expiration checks.
# custom:
#   short_name: builder_image_param_v2
#   failure_msg: '%s'
#   solution: Provide a non-empty BUILDER_IMAGE using a pinned image from a pre-approved location.
#   effective_on: 2027-03-15T00:00:00Z
#   collections:
#   - redhat
#   - redhat_security
deny contains result if {
	some error in _builder_image_param_errors_v2
	result := _with_builder_effective_on_v2(metadata.result_helper(rego.metadata.chain(), [error.msg]), error)
}

# METADATA
# title: Rule data (v2)
# description: >-
#   Verify the rule data used by this package, `allowed_rpm_ostree_builder_image_prefixes`, is in
#   the expected format. Unlike rule_data, a present value of the wrong type (for example a scalar
#   or a string containing JSON text) is rejected instead of silently skipping the check.
# custom:
#   short_name: rule_data_v2
#   failure_msg: "%s"
#   solution: >-
#     Make sure the `allowed_rpm_ostree_builder_image_prefixes` rule data is in the expected format
#     in the data source.
#   collections:
#   - redhat
#   - redhat_security
#   effective_on: 2027-02-15T00:00:00Z
#
deny contains result if {
	some e in rule_data_errors_v2
	result := metadata.result_helper_with_severity(rego.metadata.chain(), [e.message], e.severity)
}

# Detect when an image reference is not pinned to a digest.
builder_image_param_errors contains error if {
	some image in _builder_images
	lib.image.parse(image).digest == ""
	error := {"msg": sprintf("BUILDER_IMAGE %q is not pinned to a digest", [image])}
}

# Detect when an image reference does not start with with any of the pre-approved prefixes.
builder_image_param_errors contains error if {
	some image in _builder_images

	# There are no matches
	count([prefix |
		some prefix in _allowed_prefixes
		startswith(image, prefix.value)
	]) == 0

	pretty_prefixes := concat(", ", [prefix.value | some prefix in _allowed_prefixes])

	error := {"msg": sprintf(
		"BUILDER_IMAGE %q does not start with a pre-approved prefix: %s",
		[image, pretty_prefixes],
	)}
}

# Detect when an image starts with a pre-approved prefix, but that prefix has expiration date.
builder_image_param_errors contains error if {
	some image in _builder_images

	# There is a match, but it has an expiration date.
	some prefix in _allowed_prefixes
	startswith(image, prefix.value)
	prefix.expires_on != ""

	error := {
		"msg": sprintf(
			"BUILDER_IMAGE %q starts with %q prefix that expires on %s",
			[image, prefix.value, prefix.expires_on],
		),
		"effective_on": prefix.expires_on,
	}
}

rule_data_errors contains error if {
	some e in j.validate_schema(rule_data.get(_rule_data_key), _rule_data_schema)

	error := {
		"message": sprintf("Rule data %s has unexpected format: %s", [_rule_data_key, e.message]),
		"severity": e.severity,
	}
}

# rule_data_errors_v2 mirrors rule_data_errors but validates the value as
# native rule data: a present scalar value is reported as a format violation
# instead of raising a builtin error that suppresses the result, and a string
# is never interpreted as serialized JSON.
rule_data_errors_v2 contains error if {
	some e in j.validate_schema_native(rule_data.get(_rule_data_key), _rule_data_schema)

	error := {
		"message": sprintf("Rule data %s has unexpected format: %s", [_rule_data_key, e.message]),
		"severity": e.severity,
	}
}

_rule_data_schema := {
	"$schema": "http://json-schema.org/draft-07/schema#",
	"type": "array",
	"items": {"anyOf": [
		{
			"type": "object",
			"properties": {"value": {"type": "string"}, "expires_on": {"type": "string"}},
			"additionalProperties": false,
			"required": ["value"],
		},
		{"type": "string"},
	]},
	"uniqueItems": true,
}

# _builder_images is a set of image references. Each corresponding to the BUILDER_IMAGE parameter
# of an rpm-ostree Task.
_builder_images contains image if {
	some att in lib.pipelinerun_attestations
	some task in tekton.tasks(att)
	"rpm-ostree" in tekton.task_names(task)
	image := tekton.task_param(task, "BUILDER_IMAGE")
}

# _allowed_prefixes is a set of objects. Each object is guaranteed to contains a `value` attribute.
# If there are no items in the underlying rule data, this rules does not produce a result.
_allowed_prefixes := prefixes if {
	allowed_prefixes := rule_data.get(_rule_data_key)
	count(allowed_prefixes) > 0
	prefixes := [_prefix_obj(prefix) | some prefix in allowed_prefixes]
}

# _prefix_obj ensures the given prefix value is wrapped in an object.
_prefix_obj(prefix) := prefix if {
	prefix.value
} else := {"value": prefix}

_with_effective_on(obj, record) := new_obj if {
	new_obj := object.union(obj, {"effective_on": record.effective_on})
} else := obj

_rule_data_key := "allowed_rpm_ostree_builder_image_prefixes"

_builder_image_param_errors_v2 contains error if {
	some error in builder_image_param_errors
}

_builder_image_param_errors_v2 contains error if {
	some att in lib.pipelinerun_attestations
	some task in tekton.tasks(att)
	"rpm-ostree" in tekton.task_names(task)
	not _has_builder_image(task)
	error := {"msg": sprintf(
		"rpm-ostree Task %q has no non-empty string BUILDER_IMAGE parameter",
		[tekton.task_name(task)],
	)}
}

_has_builder_image(task) if {
	value := tekton.task_param(task, "BUILDER_IMAGE")
	is_string(value)
	value != ""
}

# A prefix expiration must not enforce the successor before its migration date.
_with_builder_effective_on_v2(result, error) := object.union(result, {"effective_on": error.effective_on}) if {
	time.parse_rfc3339_ns(error.effective_on) > time.parse_rfc3339_ns(result.effective_on)
} else := result
