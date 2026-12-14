# METADATA
# title: Release-time CVE checks
#
# description: >-
#   Checks based on release-time CVE scan data produced by a collector pipeline
#   running the "cve" collector. Note that we're using only release-time CVE
#   scan data here, the build-time CVE scan is ignored. The main goal is to
#   warn about fixed "Critical" and "Important" CVEs, and to block the release
#   when the fix has been available for longer than the configured grace period.
#
package release_time_cve

import rego.v1

import data.lib.json as j
import data.lib.metadata
import data.lib.rule_data
import data.lib.time as lib_time

# METADATA
# title: No blocking fixed CVEs
#
# description: >-
#   When a fixed CVE with "Critical" or "Important" severity is detected, a warning
#   is produced. If the CVE fix has been available longer than the configured grace
#   period for that severity, a violation is produced. The default grace period is 30
#   days for "Critical" severity CVEs and 90 days for "Important" CVEs.
#
# custom:
#   short_name: no_blocking_cves
#
#   failure_msg: "Found %s CVE %s fixed by advisory %s released
#     on %s; the configured %d-day grace period %s"
#
#   solution: Apply the fix from the advisory to remediate the CVE,
#     then rebuild the component
#
#   # This is expected to run in the release pipeline only since it
#   # relies on collector data which wouldn't be present otherwise
#   pipeline_intention: [release, production, staging]
#
#   collections: [redhat, redhat_security]
#
#   # Set the date far in the future because we want to roll this out initially
#   # as a warning only. Expect to change this to an earlier date once we are
#   # confident everything is working as expected
#   effective_on: 2027-07-01T00:00:00Z
#
deny contains result if {
	# Skip if the pipeline intention indicates we're not in a release pipeline
	metadata.pipeline_intention_match(rego.metadata.chain())

	# Should look something like this:
	#   {"CRITICAL": [], "IMPORTANT": [{"advisory": "RHSA-2026:109348",
	#   "released_on": "2026-12-07T22:38:33Z", "cves": ["CVE-2026-124851"],
	#   "components": ["cli-v09"]}]}
	# (To see where this data comes from look at the inject-runtime-data step in
	# the verify-conforma-konflux-ta and hack/inject-data-source.sh in cli repo.)
	rhsa_data := object.get(rule_data.runtime_data("collector_data"), "rhsa", {})

	some severity, grace_days in _grace_period_days
	some advisory_info in rhsa_data[severity]
	input.component_name in advisory_info.components
	some cve in advisory_info.cves

	# Avoids producing an extra non-useful violation for unlikely edge case scenarios
	# involving malformed collector data. Removing it breaks some edge case testing.
	is_string(cve)
	cve != ""
	is_string(advisory_info.advisory)
	advisory_info.advisory != ""

	# Explicitly evaluate the grace period so invalid timestamps remain undefined.
	within_grace_period := _within_grace_period(advisory_info.released_on, severity)
	released_ns := time.parse_rfc3339_ns(advisory_info.released_on)

	# Round up so a positive fraction of a day is never reported as zero days.
	days_remaining := ceil(grace_days - ((lib_time.effective_current_time_ns - released_ns) / _day_ns))

	# Decide if it should be a violation or warning based on whether we are within
	# the grace period of now. Also prepare some appropriate explanation text.
	grace_period_status := {
		true: {
			"severity": "warning",
			"message": sprintf(
				"will expire within %d %s, after which this becomes a blocking violation",
				[days_remaining, object.get({1: "day"}, days_remaining, "days")],
			),
		},
		false: {"severity": "failure", "message": "has expired"},
	}[within_grace_period]

	result := object.union(
		metadata.result_helper_with_term(
			rego.metadata.chain(),
			[severity, cve, advisory_info.advisory, advisory_info.released_on, grace_days, grace_period_status.message],
			cve,
		),
		# Passing this as part of the result signals to the Conforma cli
		# whether it should be treated as a violation or warning
		# (Beware this is not related at all to the CVE severity.)
		{"severity": grace_period_status.severity},
	)
}

# METADATA
# title: Runtime CVE data is present and valid
#
# description: >-
#   Require runtime collector data with `rhsa` CRITICAL and IMPORTANT arrays and
#   validate advisory IDs, release timestamps, CVE entries, and affected component
#   names. Require input.component_name to associate advisories with the evaluated
#   component. Empty severity arrays represent a successful collection with no advisories.
#
# custom:
#   short_name: cve_collector_data_valid
#
#   failure_msg: 'CVE collector data problem: %s'
#
#   solution: >-
#     For problems related to the cve collector data or the component name, please
#     file a support ticket.
#
#   # This is expected to run in the release pipeline only since it
#   # relies on collector data which wouldn't be present otherwise
#   pipeline_intention: [release, production, staging]
#
#   collections: [redhat, redhat_security]
#
#   # Set the date far in the future because we want to roll this out initially
#   # as a warning only. Expect to change this to an earlier date once we are
#   # confident everything is working as expected
#   effective_on: 2027-07-01T00:00:00Z
#
deny contains result if {
	metadata.pipeline_intention_match(rego.metadata.chain())
	some message in _collector_data_errors
	result := metadata.result_helper_with_severity(rego.metadata.chain(), [message], "failure")
}

# METADATA
# title: Grace-period rule data is valid
# description: >-
#   Confirm that release_time_cve_leeway specifies non-negative integer day counts
#   for the supported advisory severity levels. Omitted severities use the defaults.
#
# custom:
#   short_name: rule_data_valid
#
#   failure_msg: '%s'
#
#   solution: >-
#     Set release_time_cve_leeway to an object mapping CRITICAL and IMPORTANT to
#     non-negative integer day counts. The failure message identifies the problem
#     with the rule data.
#
#   collections: [redhat, redhat_security, policy_data]
#
#   # Set the date far in the future because we want to roll this out initially
#   # as a warning only. Expect to change this to an earlier date once we are
#   # confident everything is working as expected
#   effective_on: 2027-07-01T00:00:00Z
#
deny contains result if {
	days_schema := {"type": "integer", "minimum": 0}
	some e in j.validate_schema(_configured_grace_periods, {
		"$schema": "http://json-schema.org/draft-07/schema#",
		"type": "object",
		"properties": {
			"CRITICAL": days_schema,
			"IMPORTANT": days_schema,
		},
		"additionalProperties": false,
	})
	message := sprintf("Rule data %s problem: %s", [_rule_data_key, e.message])
	result := metadata.result_helper_with_severity(rego.metadata.chain(), [message], e.severity)
}

_valid_component_name(name) if {
	is_string(name)
	name != ""
}

# Validate the raw namespace: runtime_data() intentionally masks missing or
# non-object namespaces with {}, which must not count as successful collection.
# The runtime data rule's effective_on date keeps these results non-blocking
# during rollout, rather than silently accepting bad data.
default _runtime_data := null

_runtime_data := data.rule_data__runtime__

_collector_data_errors contains "data.rule_data__runtime__ is required and must be an object" if {
	not is_object(_runtime_data)
}

_collector_data_errors contains "data.rule_data__runtime__.collector_data is required and must be an object" if {
	is_object(_runtime_data)
	not is_object(object.get(_runtime_data, "collector_data", null))
}

_collector_data_errors contains message if {
	is_object(_runtime_data.collector_data)
	not is_object(object.get(_runtime_data.collector_data, "rhsa", null))
	message := concat(" ", [
		"data.rule_data__runtime__.collector_data.rhsa is required and must be an object.",
		"Perhaps you need to configure your release so it has a collector pipeline with the cve collector enabled",
	])
}

_collector_data_errors contains e.message if {
	is_object(_runtime_data.collector_data.rhsa)
	advisories := {
		"type": "array",
		"items": {
			"type": "object",
			"required": ["advisory", "released_on", "cves", "components"],
			"properties": {
				"advisory": {"type": "string", "minLength": 1},
				# OPA's date-time format also accepts date-only strings. The parser
				# check in _runtime_data_errors below further requires RFC 3339.
				"released_on": {"type": "string", "format": "date-time"},
				"cves": {
					"type": "array",
					"minItems": 1,
					"items": {"type": "string", "minLength": 1},
				},
				"components": {
					"type": "array",
					"minItems": 1,
					"items": {"type": "string", "minLength": 1},
				},
			},
		},
	}
	some e in j.validate_schema(_runtime_data.collector_data.rhsa, {
		"$schema": "http://json-schema.org/draft-07/schema#",
		"type": "object",
		"required": ["CRITICAL", "IMPORTANT"],
		"properties": {
			"CRITICAL": advisories,
			"IMPORTANT": advisories,
		},
		"additionalProperties": false,
	})
}

# Use the same parser as grace-period evaluation. JSON Schema's date-time
# checker also accepts date-only strings, which that parser cannot evaluate.
# Only report parser errors when the format check passes, to avoid duplicates.
_collector_data_errors contains message if {
	is_object(_runtime_data.collector_data.rhsa)
	some severity, advisories in _runtime_data.collector_data.rhsa
	is_array(advisories)
	some index, advisory in advisories
	is_string(advisory.released_on)
	[true, _] = json.match_schema(json.marshal(advisory.released_on), {"type": "string", "format": "date-time"})
	not time.parse_rfc3339_ns(advisory.released_on)
	message := sprintf("%s.%d.released_on: Must be an RFC 3339 timestamp", [severity, index])
}

# (Technically this one is not actually collector data but that's fine)
_collector_data_errors contains "input.component_name is required and must be a non-empty string" if {
	name := object.get(input, "component_name", null)
	not _valid_component_name(name)
}

_rule_data_key := "release_time_cve_leeway"
_known_default_grace_periods := rule_data.defaults[_rule_data_key]
_expected_grace_period_keys := object.keys(_known_default_grace_periods)
_configured_grace_periods := rule_data.get(_rule_data_key)

# If the configured grace periods map is missing an expected key we merge
# in the default value for it. Also we filter out any unexpected keys.
# Should look something like this: {"CRITICAL": 30, "IMPORTANT": 90}.
_grace_period_days := sanitized_grace_periods if {
	# Only do the sanitizing if its an object. If it's anything else then
	# the validate_schema check would already be producing a violation
	is_object(_configured_grace_periods)
	sanitized_grace_periods := object.union(
		_known_default_grace_periods,
		object.filter(_configured_grace_periods, _expected_grace_period_keys),
	)
} else := _configured_grace_periods

_day_ns := ((24 * 60) * 60) * 1000000000

# Undefined for invalid timestamps or unsupported severities, rather than treating
# missing or malformed data as an advisory whose grace period has expired.
_within_grace_period(released_on, severity) := within if {
	released_ns := time.parse_rfc3339_ns(released_on)
	grace_days := _grace_period_days[severity]
	within := released_ns > (lib_time.effective_current_time_ns - (grace_days * _day_ns))
}
