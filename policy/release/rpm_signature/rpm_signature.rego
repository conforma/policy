#
# METADATA
# title: RPM Signature
# description: >-
#   This package provides rules for verifying the signatures of RPMs identified in the the SLSA
#   Provenance attestation.
#
package rpm_signature

import rego.v1

import data.lib
import data.lib.json as j
import data.lib.metadata
import data.lib.rule_data

# METADATA
# title: Allowed RPM signature key
# description: >-
#   The SLSA Provenance attestation for the image is inspected to ensure RPMs have been signed by
#   pre-defined set of signing keys. The list of signing keys can be set via the
#   `allowed_rpm_signature_keys` rule data. Use the special value "unsigned" to allow unsigned RPMs.
# custom:
#   short_name: allowed
#   failure_msg: "Signing key %q is not one of the allowed keys: %s"
#   solution: >-
#     Make sure to use RPMs that have been signed by the expected signing key. An RPM lacking such
#     signature, usually indicated the RPM is not ready for consumption.
#   collections:
#   - redhat
#   - redhat_rpms
#   - redhat_security
#   effective_on: 2024-10-05T00:00:00Z
#
deny contains result if {
	some key in _signature_keys
	not key in _allowed_rpm_signature_keys
	result := metadata.result_helper_with_term(rego.metadata.chain(), [key, _allowed_rpm_signature_keys], key)
}

# METADATA
# title: Result format
# description: >-
#   Confirm the format of the RPMS_DATA result is in the expected format.
# custom:
#   short_name: result_format
#   failure_msg: '%s'
#   collections:
#   - redhat
#   - redhat_rpms
#   - redhat_security
#   effective_on: 2024-10-05T00:00:00Z
#
deny contains result if {
	some error in _result_format_errors
	result := metadata.result_helper(rego.metadata.chain(), [error])
}

# METADATA
# title: Rule data provided
# description: >-
#   Confirm the expected `allowed_rpm_signature_keys` rule data key has been provided in the
#   expected format.
# custom:
#   short_name: rule_data_provided
#   failure_msg: '%s'
#   collections:
#   - redhat
#   - redhat_rpms
#   - policy_data
#   - redhat_security
#   effective_on: 2024-10-05T00:00:00Z
#
deny contains result if {
	some e in _rule_data_errors
	result := metadata.result_helper_with_severity(rego.metadata.chain(), [e.message], e.severity)
}

# METADATA
# title: RPM signature results have integer key counts (v2)
# description: >-
#   Every present RPMS_DATA result is an object containing a keys object with integer values.
# custom:
#   short_name: result_format_v2
#   failure_msg: '%s'
#   effective_on: 2027-03-15T00:00:00Z
#   collections:
#   - redhat
#   - redhat_rpms
#   - redhat_security
deny contains result if {
	some error in _result_format_errors_v2
	result := metadata.result_helper(rego.metadata.chain(), [error])
}

# METADATA
# title: Rule data provided (v2)
# description: >-
#   Confirm the expected `allowed_rpm_signature_keys` rule data key has been provided in the
#   expected format. Unlike rule_data_provided, a present value of the wrong type (for example
#   a scalar or a string containing JSON text) is rejected instead of silently skipping the check.
# custom:
#   short_name: rule_data_provided_v2
#   failure_msg: '%s'
#   collections:
#   - redhat
#   - redhat_rpms
#   - policy_data
#   - redhat_security
#   effective_on: 2027-02-15T00:00:00Z
#
deny contains result if {
	some e in _rule_data_errors_v2
	result := metadata.result_helper_with_severity(rego.metadata.chain(), [e.message], e.severity)
}

_allowed_rpm_signature_keys := rule_data.get("allowed_rpm_signature_keys")

_signature_keys contains key if {
	some result in lib.results_named(_rpms_data_result_name)
	some key, num in result.value.keys
	num > 0
}

_result_format_errors contains msg if {
	some result in lib.results_named(_rpms_data_result_name)

	value := json.marshal(result.value)
	some violation in json.match_schema(
		value,
		{
			"$schema": "http://json-schema.org/draft-07/schema#",
			"type": "object",
			"properties": {"keys": {
				"type": "object",
				"patternProperties": {".*": {"type": "integer"}},
			}},
			"additionalProperties": true,
		},
	)[1]
	msg := sprintf("Task result has unexpected format: %s", [violation.error])
}

_rule_data_errors contains error if {
	some e in j.validate_schema(_allowed_rpm_signature_keys, _rule_data_schema)
	error := {
		"message": sprintf("Rule data has unexpected format: %s", [e.message]),
		"severity": e.severity,
	}
}

_rule_data_errors contains error if {
	some key in _allowed_rpm_signature_keys
	not _is_valid_key(key)
	error := {
		"message": sprintf("Unexpected format of signing key %q", [key]),
		"severity": "failure",
	}
}

# _rule_data_errors_v2 mirrors the schema check of _rule_data_errors but
# validates the value as native rule data: a present scalar value is reported
# as a format violation instead of raising a builtin error that suppresses the
# result, and a string is never interpreted as serialized JSON. The
# signing-key format check above is not twinned: the legacy rule keeps
# enforcing it.
_rule_data_errors_v2 contains error if {
	some e in j.validate_schema_native(_allowed_rpm_signature_keys, _rule_data_schema)
	error := {
		"message": sprintf("Rule data has unexpected format: %s", [e.message]),
		"severity": e.severity,
	}
}

_rule_data_schema := {
	"$schema": "http://json-schema.org/draft-07/schema#",
	"type": "array",
	"items": {"type": "string"},
	"uniqueItems": true,
	"minItems": 1,
}

_is_valid_key(key) if {
	# "unsigned" is a special value that indicates no signatures.
	key == "unsigned"
} else if {
	# Rego's JSON Schema processor doesn't seem to handle "pattern". So we do it "manually" here :(
	regex.match(`[a-fA-F0-9]{16}`, key)
}

_rpms_data_result_name := "RPMS_DATA"

_result_format_errors_v2 contains msg if {
	some result in lib.results_named(_rpms_data_result_name)
	schema := {
		"$schema": "http://json-schema.org/draft-07/schema#",
		"type": "object",
		"required": ["keys"],
		"properties": {"keys": {
			"type": "object",
			"patternProperties": {".*": {"type": "integer"}},
		}},
		"additionalProperties": true,
	}
	some violation in json.match_schema(json.marshal(result.value), schema)[1]
	msg := sprintf("Task result has unexpected format: %s", [violation.error])
}
