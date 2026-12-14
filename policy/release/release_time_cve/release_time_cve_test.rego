package release_time_cve_test

import rego.v1

import data.lib.assertions
import data.release_time_cve

_now := time.parse_rfc3339_ns("2026-10-30T14:37:22Z")

_advisory(id, released_on, cves) := {
	"advisory": id,
	"released_on": released_on,
	"cves": cves,
	"components": ["konflux-component-a"],
}

_collector(scan) := {"rhsa": object.union({"CRITICAL": [], "IMPORTANT": []}, scan.rhsa)}

_format_result(message) := {
	"code": "release_time_cve.cve_collector_data_valid",
	"msg": sprintf("CVE collector data problem: %s", [message]),
	"severity": "failure",
}

_leeway_result(message, severity) := {
	"code": "release_time_cve.rule_data_valid",
	"msg": sprintf("Rule data release_time_cve_leeway problem: %s", [message]),
	"severity": severity,
}

_result(severity, cve, advisory, released_on, days) := {
	"code": "release_time_cve.no_blocking_cves",
	"msg": sprintf(
		"Found %s CVE %s fixed by advisory %s released on %s; the configured %d-day grace period has expired",
		[severity, cve, advisory, released_on, days],
	),
	"term": cve,
	"severity": "failure",
}

_warning_result(severity, cve, advisory, released_on, days, remaining) := {
	"code": "release_time_cve.no_blocking_cves",
	"msg": sprintf(
		"Found %s CVE %s fixed by advisory %s released on %s; the configured %d-day grace period will expire within %s, after which this becomes a blocking violation",
		[severity, cve, advisory, released_on, days, remaining],
	),
	"term": cve,
	"severity": "warning",
}

test_release_reports_cves_with_severity_based_on_grace_periods if {
	scan := {"rhsa": {
		"CRITICAL": [
			_advisory("RHSA-2026:58936", "2026-08-03T14:37:22Z", ["CVE-2024-1234", "CVE-2024-1235"]),
			_advisory("RHSA-2026:52036", "2026-10-03T14:37:22Z", ["CVE-2024-8765"]),
		],
		"IMPORTANT": [
			_advisory("RHSA-2026:55440", "2026-07-30T14:37:22Z", ["CVE-2024-2345"]),
			_advisory("RHSA-2026:55441", "2026-08-30T14:37:22Z", ["CVE-2024-9999"]),
		],
	}}

	expected := {
		_result("CRITICAL", "CVE-2024-1234", "RHSA-2026:58936", "2026-08-03T14:37:22Z", 30),
		_result("CRITICAL", "CVE-2024-1235", "RHSA-2026:58936", "2026-08-03T14:37:22Z", 30),
		_result("IMPORTANT", "CVE-2024-2345", "RHSA-2026:55440", "2026-07-30T14:37:22Z", 90),
		_warning_result("CRITICAL", "CVE-2024-8765", "RHSA-2026:52036", "2026-10-03T14:37:22Z", 30, "3 days"),
		_warning_result("IMPORTANT", "CVE-2024-9999", "RHSA-2026:55441", "2026-08-30T14:37:22Z", 90, "29 days"),
	}
	assertions.assert_equal_results(release_time_cve.deny, expected) with data.rule_data__runtime__.collector_data as scan
		with data.rule_data.pipeline_intention as "release"
		with data.config.policy.when_ns as _now
		with input.component_name as "konflux-component-a"
}

test_snapshot_advisories_are_scoped_to_each_component if {
	released_on := "2026-07-03T14:37:22Z"
	scan := {"rhsa": {
		"CRITICAL": [
			_advisory("a-only", released_on, ["CVE-2024-1001"]),
			object.union(_advisory("b-only", released_on, ["CVE-2024-1002"]), {"components": ["konflux-component-b"]}),
		],
		"IMPORTANT": [object.union(
			_advisory("shared", released_on, ["CVE-2024-1003"]),
			{"components": ["konflux-component-a", "konflux-component-b"]},
		)],
	}}
	shared := _result("IMPORTANT", "CVE-2024-1003", "shared", released_on, 90)
	cases := [
		{"name": "konflux-component-a", "expected": {shared, _result("CRITICAL", "CVE-2024-1001", "a-only", released_on, 30)}},
		{"name": "konflux-component-b", "expected": {shared, _result("CRITICAL", "CVE-2024-1002", "b-only", released_on, 30)}},
		{"name": "konflux-component-c", "expected": set()},
	]
	every tc in cases {
		assertions.assert_equal_results(release_time_cve.deny, tc.expected) with input.component_name as tc.name
			with data.rule_data__runtime__.collector_data as scan
			with data.rule_data.pipeline_intention as "release"
			with data.config.policy.when_ns as _now
	}
}

test_recent_advisories_are_scoped_to_each_component if {
	scan := _collector({"rhsa": {"CRITICAL": [_advisory("recent", "2026-10-03T14:37:22Z", ["CVE-2024-1234"])]}})
	expected := {_warning_result("CRITICAL", "CVE-2024-1234", "recent", "2026-10-03T14:37:22Z", 30, "3 days")}
	cases := [
		{"name": "konflux-component-a", "expected": expected},
		{"name": "konflux-component-b", "expected": set()},
	]
	every tc in cases {
		assertions.assert_equal_results(release_time_cve.deny, tc.expected) with input.component_name as tc.name
			with data.rule_data__runtime__.collector_data as scan
			with data.rule_data.pipeline_intention as "release"
			with data.config.policy.when_ns as _now
	}
}

test_invalid_component_name_reports_format_error if {
	scan := _collector({"rhsa": {"CRITICAL": [_advisory("expired", "2026-08-03T14:37:22Z", ["CVE-2024-1234"])]}})
	expected := {_format_result("input.component_name is required and must be a non-empty string")}
	assertions.assert_equal_results(release_time_cve.deny, expected) with input as {}
		with data.rule_data__runtime__.collector_data as scan
		with data.rule_data.pipeline_intention as "release"
		with data.config.policy.when_ns as _now
	every name in ["", null, 42, false, [], {}] {
		assertions.assert_equal_results(release_time_cve.deny, expected) with input.component_name as name
			with data.rule_data__runtime__.collector_data as scan
			with data.rule_data.pipeline_intention as "release"
			with data.config.policy.when_ns as _now
	}
}

test_collector_validation_includes_other_components if {
	advisory := object.union(
		_advisory("invalid", "not-a-date", ["CVE-2024-1234"]),
		{"components": ["konflux-component-b"]},
	)
	scan := _collector({"rhsa": {"CRITICAL": [advisory]}})
	expected := {_format_result("CRITICAL.0.released_on: Does not match format 'date-time'")}
	assertions.assert_equal_results(release_time_cve.deny, expected) with input.component_name as "konflux-component-a"
		with data.rule_data__runtime__.collector_data as scan
		with data.rule_data.pipeline_intention as "release"
		with data.config.policy.when_ns as _now
}

test_within_grace_period if {
	assertions.assert_equal(
		release_time_cve._within_grace_period("2026-10-03T14:37:22Z", "CRITICAL"),
		true,
	) with data.config.policy.when_ns as _now
	assertions.assert_equal(
		release_time_cve._within_grace_period("2026-09-30T14:37:22Z", "CRITICAL"),
		false,
	) with data.config.policy.when_ns as _now
	assertions.assert_equal(
		release_time_cve._within_grace_period("2026-08-30T14:37:22Z", "IMPORTANT"),
		true,
	) with data.config.policy.when_ns as _now
	assertions.assert_equal(
		release_time_cve._within_grace_period("2026-07-30T14:37:22Z", "IMPORTANT"),
		false,
	) with data.config.policy.when_ns as _now
}

test_grace_period_boundaries if {
	every now in [_now, time.parse_rfc3339_ns("2027-07-02T00:00:00Z")] {
		critical_release_ns := time.add_date(now, 0, 0, -30)
		important_release_ns := time.add_date(now, 0, 0, -90)
		critical_at_30_days := time.format([critical_release_ns, "UTC", "2006-01-02T15:04:05Z07:00"])
		important_at_90_days := time.format([important_release_ns, "UTC", "2006-01-02T15:04:05Z07:00"])
		critical_under_30_days := time.format([critical_release_ns + 1, "UTC", "2006-01-02T15:04:05.999999999Z07:00"])
		important_under_90_days := time.format([important_release_ns + 1, "UTC", "2006-01-02T15:04:05.999999999Z07:00"])
		scan := {"rhsa": {
			"CRITICAL": [
				_advisory("at-30", critical_at_30_days, ["CVE-2024-0001"]),
				_advisory("under-30", critical_under_30_days, ["CVE-2024-0002"]),
			],
			"IMPORTANT": [
				_advisory("at-90", important_at_90_days, ["CVE-2024-0003"]),
				_advisory("under-90", important_under_90_days, ["CVE-2024-0004"]),
			],
		}}

		# One nanosecond before expiry, "within 1 day" is only an upper bound.
		expected := {
			_result("CRITICAL", "CVE-2024-0001", "at-30", critical_at_30_days, 30),
			_result("IMPORTANT", "CVE-2024-0003", "at-90", important_at_90_days, 90),
			_warning_result("CRITICAL", "CVE-2024-0002", "under-30", critical_under_30_days, 30, "1 day"),
			_warning_result("IMPORTANT", "CVE-2024-0004", "under-90", important_under_90_days, 90, "1 day"),
		}
		assertions.assert_equal_results(release_time_cve.deny, expected) with data.rule_data__runtime__.collector_data as scan
			with data.rule_data.pipeline_intention as "release"
			with data.config.policy.when_ns as now
			with input.component_name as "konflux-component-a"
	}
}

test_configured_leeway_overrides_defaults if {
	scan := {"rhsa": {
		"CRITICAL": [
			_advisory("at-1", "2026-10-29T14:37:22Z", ["CVE-2024-0009"]),
			_advisory("under-1", "2026-10-29T14:37:23Z", ["CVE-2024-0011"]),
		],
		"IMPORTANT": [
			_advisory("at-3", "2026-10-27T14:37:22Z", ["CVE-2024-0010"]),
			_advisory("under-3", "2026-10-27T14:37:23Z", ["CVE-2024-0021"]),
		],
	}}
	leeway := {"CRITICAL": 1, "IMPORTANT": 3}
	expected := {
		_result("CRITICAL", "CVE-2024-0009", "at-1", "2026-10-29T14:37:22Z", 1),
		_result("IMPORTANT", "CVE-2024-0010", "at-3", "2026-10-27T14:37:22Z", 3),
		_warning_result("CRITICAL", "CVE-2024-0011", "under-1", "2026-10-29T14:37:23Z", 1, "1 day"),
		_warning_result("IMPORTANT", "CVE-2024-0021", "under-3", "2026-10-27T14:37:23Z", 3, "1 day"),
	}
	assertions.assert_equal_results(release_time_cve.deny, expected) with data.rule_data__runtime__.collector_data as scan
		with data.rule_data__configuration__.release_time_cve_leeway as leeway
		with data.rule_data.pipeline_intention as "release"
		with data.config.policy.when_ns as _now
		with input.component_name as "konflux-component-a"
}

test_fixes_available_now_respect_zero_and_nonzero_grace_periods if {
	released_on := "2026-10-30T14:37:22Z"
	scan := {"rhsa": {
		"CRITICAL": [_advisory("critical", released_on, ["CVE-2024-0001"])],
		"IMPORTANT": [_advisory("important", released_on, ["CVE-2024-0002"])],
	}}
	cases := [
		{"days": 0, "expected": {
			_result("CRITICAL", "CVE-2024-0001", "critical", released_on, 0),
			_result("IMPORTANT", "CVE-2024-0002", "important", released_on, 0),
		}},
		{"days": 1, "expected": {
			_warning_result("CRITICAL", "CVE-2024-0001", "critical", released_on, 1, "1 day"),
			_warning_result("IMPORTANT", "CVE-2024-0002", "important", released_on, 1, "1 day"),
		}},
	]
	every tc in cases {
		assertions.assert_equal_results(release_time_cve.deny, tc.expected) with data.rule_data__runtime__.collector_data as scan
			with data.rule_data__configuration__.release_time_cve_leeway as {"CRITICAL": tc.days, "IMPORTANT": tc.days}
			with data.rule_data.pipeline_intention as "release"
			with data.config.policy.when_ns as _now
			with input.component_name as "konflux-component-a"
	}
}

test_partial_leeway_override_uses_defaults_for_omitted_severities if {
	scan := {"rhsa": {
		"CRITICAL": [_advisory("at-1", "2026-10-29T14:37:22Z", ["CVE-2024-0012"])],
		"IMPORTANT": [
			_advisory("recent-important", "2026-10-30T14:37:21Z", ["CVE-2024-0013"]),
			_advisory("expired-important", "2026-07-30T14:37:22Z", ["CVE-2024-0016"]),
		],
	}}
	expected := {
		_result("CRITICAL", "CVE-2024-0012", "at-1", "2026-10-29T14:37:22Z", 1),
		_result("IMPORTANT", "CVE-2024-0016", "expired-important", "2026-07-30T14:37:22Z", 90),
		_warning_result("IMPORTANT", "CVE-2024-0013", "recent-important", "2026-10-30T14:37:21Z", 90, "90 days"),
	}
	assertions.assert_equal_results(release_time_cve.deny, expected) with data.rule_data__runtime__.collector_data as scan
		with data.rule_data__configuration__.release_time_cve_leeway as {"CRITICAL": 1}
		with data.rule_data.pipeline_intention as "release"
		with data.config.policy.when_ns as _now
		with input.component_name as "konflux-component-a"
}

test_grace_period_days_merges_defaults if {
	cases := [
		{"configured": {}, "expected": {"CRITICAL": 30, "IMPORTANT": 90}},
		{"configured": {"CRITICAL": 1}, "expected": {"CRITICAL": 1, "IMPORTANT": 90}},
		{"configured": {"IMPORTANT": 3}, "expected": {"CRITICAL": 30, "IMPORTANT": 3}},
		{"configured": {"CRITICAL": 0}, "expected": {"CRITICAL": 0, "IMPORTANT": 90}},
		{"configured": {"IMPORTANT": 0}, "expected": {"CRITICAL": 30, "IMPORTANT": 0}},
		{"configured": {"CRITICAL": 0, "IMPORTANT": 0}, "expected": {"CRITICAL": 0, "IMPORTANT": 0}},
	]
	every tc in cases {
		assertions.assert_equal(release_time_cve._grace_period_days, tc.expected) with data.rule_data__configuration__.release_time_cve_leeway as tc.configured
	}
}

test_grace_period_days_excludes_unknown_severities if {
	assertions.assert_equal(release_time_cve._grace_period_days, {
		"CRITICAL": 1,
		"IMPORTANT": 90,
	}) with data.rule_data__configuration__.release_time_cve_leeway as {"CRITICAL": 1, "UNKNOWN": 10}
}

test_grace_period_days_preserves_non_object_values if {
	every configured in [[], "invalid", 42, null, false, true] {
		assertions.assert_equal(release_time_cve._grace_period_days, configured) with data.rule_data__configuration__.release_time_cve_leeway as configured
	}
}

test_unknown_leeway_severity_warns_without_enforcing_it if {
	scan := {"rhsa": {
		"CRITICAL": [_advisory("critical", "2026-08-03T14:37:22Z", ["CVE-2024-0014"])],
		"UNKNOWN": [_advisory("unknown", "2026-08-03T14:37:22Z", ["CVE-2024-0015"])],
		"IMPORTANT": [],
	}}
	expected := {
		_result("CRITICAL", "CVE-2024-0014", "critical", "2026-08-03T14:37:22Z", 1),
		_format_result("(Root): Additional property UNKNOWN is not allowed"),
		_leeway_result("(Root): Additional property UNKNOWN is not allowed", "warning"),
	}
	assertions.assert_equal_results(release_time_cve.deny, expected) with data.rule_data__runtime__.collector_data as scan
		with data.rule_data__configuration__.release_time_cve_leeway as {"CRITICAL": 1, "UNKNOWN": 10}
		with data.rule_data.pipeline_intention as "release"
		with data.config.policy.when_ns as _now
		with input.component_name as "konflux-component-a"
}

test_leeway_rule_data_valid if {
	assertions.assert_empty(release_time_cve.deny) with data.rule_data__runtime__.collector_data as _collector({"rhsa": {}})
	assertions.assert_empty(release_time_cve.deny) with data.rule_data__runtime__.collector_data as _collector({"rhsa": {}})
		with data.rule_data__configuration__.release_time_cve_leeway as {"CRITICAL": 7, "IMPORTANT": 21}
}

test_leeway_rule_data_invalid if {
	leeway := {
		"CRITICAL": -1,
		"IMPORTANT": "sixty",
		"UNKNOWN": 10,
	}
	expected := {
		_leeway_result("IMPORTANT: Invalid type. Expected: integer, given: string", "failure"),
		_leeway_result("CRITICAL: Must be greater than or equal to 0", "failure"),
		_leeway_result("(Root): Additional property UNKNOWN is not allowed", "warning"),
	}
	assertions.assert_equal_results(release_time_cve.deny, expected) with data.rule_data__runtime__ as {}
		with data.rule_data__configuration__.release_time_cve_leeway as leeway
}

test_leeway_rule_data_not_an_object if {
	expected := {_leeway_result("(Root): Invalid type. Expected: object, given: array", "failure")}
	assertions.assert_equal_results(release_time_cve.deny, expected) with data.rule_data__runtime__ as {}
		with data.rule_data__configuration__.release_time_cve_leeway as []
}

test_non_object_leeway_reports_format_error_without_cve_results if {
	scan := {"rhsa": {
		"CRITICAL": [
			_advisory("expired-critical", "2026-08-03T14:37:22Z", ["CVE-2024-0017"]),
			_advisory("recent-critical", "2026-10-03T14:37:22Z", ["CVE-2024-0018"]),
		],
		"IMPORTANT": [
			_advisory("expired-important", "2026-07-30T14:37:22Z", ["CVE-2024-0019"]),
			_advisory("recent-important", "2026-08-30T14:37:22Z", ["CVE-2024-0020"]),
		],
	}}
	expected := {_leeway_result("(Root): Invalid type. Expected: object, given: array", "failure")}
	assertions.assert_equal_results(release_time_cve.deny, expected) with data.rule_data__runtime__.collector_data as scan
		with data.rule_data__configuration__.release_time_cve_leeway as []
		with data.rule_data.pipeline_intention as "release"
		with data.config.policy.when_ns as _now
		with input.component_name as "konflux-component-a"
}

test_no_cve_results_on_other_pipelines if {
	scan := {"rhsa": {"CRITICAL": [
		_advisory("old", "2026-08-03T14:37:22Z", ["CVE-2024-1234"]),
		_advisory("recent", "2026-10-03T14:37:22Z", ["CVE-2024-1235"]),
	]}}

	every pipeline in ["build", null] {
		assertions.assert_empty(release_time_cve.deny) with data.rule_data__runtime__.collector_data as scan
			with data.rule_data.pipeline_intention as pipeline
			with data.config.policy.when_ns as _now
			with input.component_name as "konflux-component-a"
	}
}

test_invalid_advisory_fields_report_all_format_problems if {
	scan := _collector({"rhsa": {"CRITICAL": [
		_advisory("no-cves", "2026-08-03T14:37:22Z", []),
		_advisory("invalid-cves", "2026-08-03T14:37:22Z", ["", 42, null]),
		_advisory("invalid-date", "not-a-date", ["CVE-2024-1234"]),
	]}})
	expected := {
		_format_result("CRITICAL.0.cves: Array must have at least 1 items"),
		_format_result("CRITICAL.1.cves.0: String length must be greater than or equal to 1"),
		_format_result("CRITICAL.1.cves.1: Invalid type. Expected: string, given: integer"),
		_format_result("CRITICAL.1.cves.2: Invalid type. Expected: string, given: null"),
		_format_result("CRITICAL.2.released_on: Does not match format 'date-time'"),
	}
	assertions.assert_equal_results(release_time_cve.deny, expected) with data.rule_data__runtime__.collector_data as scan
		with data.rule_data.pipeline_intention as "release"
		with data.config.policy.when_ns as _now
		with input.component_name as "konflux-component-a"
}

test_missing_advisory_fields_report_format_problems if {
	advisory := _advisory("recent", "2026-10-03T14:37:22Z", ["CVE-2024-1234"])
	every field in ["advisory", "released_on", "cves", "components"] {
		scan := _collector({"rhsa": {"CRITICAL": [object.remove(advisory, [field])]}})
		expected := {_format_result(sprintf("CRITICAL.0: %s is required", [field]))}
		assertions.assert_equal_results(release_time_cve.deny, expected) with data.rule_data__runtime__.collector_data as scan
			with data.rule_data.pipeline_intention as "release"
			with data.config.policy.when_ns as _now
			with input.component_name as "konflux-component-a"
	}
}

test_non_object_runtime_namespace if {
	expected := {_format_result("data.rule_data__runtime__ is required and must be an object")}
	every runtime in [null, [], "invalid", `{"collector_data":{"rhsa":{"CRITICAL":[],"IMPORTANT":[]}}}`, 42, false, true] {
		assertions.assert_equal_results(release_time_cve.deny, expected) with data.rule_data__runtime__ as runtime
			with data.rule_data.pipeline_intention as "release"
			with input.component_name as "konflux-component-a"
	}
}

test_non_object_collector_data if {
	expected := {_format_result("data.rule_data__runtime__.collector_data is required and must be an object")}
	every collector_data in [null, [], "invalid", `{"rhsa":{"CRITICAL":[],"IMPORTANT":[]}}`, 42, false, true] {
		assertions.assert_equal_results(release_time_cve.deny, expected) with data.rule_data__runtime__.collector_data as collector_data
			with data.rule_data.pipeline_intention as "release"
			with input.component_name as "konflux-component-a"
	}
}

test_non_object_rhsa if {
	expected := {_format_result("data.rule_data__runtime__.collector_data.rhsa is required and must be an object. Perhaps you need to configure your release so it has a collector pipeline with the cve collector enabled")}
	every rhsa in [null, [], "invalid", `{"CRITICAL":[],"IMPORTANT":[]}`, 42, false, true, [[_advisory("invalid", "2026-08-03", ["CVE-2024-1234"])]]] {
		assertions.assert_equal_results(release_time_cve.deny, expected) with data.rule_data__runtime__.collector_data as {"rhsa": rhsa}
			with data.rule_data.pipeline_intention as "release"
			with input.component_name as "konflux-component-a"
	}
}

test_invalid_runtime_structure if {
	cases := [
		{"runtime": {}, "message": "data.rule_data__runtime__.collector_data is required and must be an object"},
		{"runtime": {"collector_data": {}}, "message": "data.rule_data__runtime__.collector_data.rhsa is required and must be an object. Perhaps you need to configure your release so it has a collector pipeline with the cve collector enabled"},
		{"runtime": {"collector_data": {"RHSA": {"CRITICAL": [], "IMPORTANT": []}}}, "message": "data.rule_data__runtime__.collector_data.rhsa is required and must be an object. Perhaps you need to configure your release so it has a collector pipeline with the cve collector enabled"},
	]
	every tc in cases {
		assertions.assert_equal_results(release_time_cve.deny, {_format_result(tc.message)}) with data.rule_data__runtime__ as tc.runtime
			with data.rule_data.pipeline_intention as "release"
			with input.component_name as "konflux-component-a"
	}
}

test_missing_severity_arrays if {
	expected := {
		_format_result("(Root): CRITICAL is required"),
		_format_result("(Root): IMPORTANT is required"),
	}
	assertions.assert_equal_results(release_time_cve.deny, expected) with data.rule_data__runtime__.collector_data as {"rhsa": {}}
		with data.rule_data.pipeline_intention as "release"
		with input.component_name as "konflux-component-a"
}

test_empty_collection_is_valid if {
	assertions.assert_empty(release_time_cve.deny) with data.rule_data__runtime__.collector_data as {"rhsa": {"CRITICAL": [], "IMPORTANT": []}}
		with data.rule_data.pipeline_intention as "release"
		with input.component_name as "konflux-component-a"
}

test_released_on_requires_parseable_rfc3339_timestamp if {
	cases := [
		{"released_on": "2026-08-03", "message": "Must be an RFC 3339 timestamp"},
		{"released_on": "2026-08-03T14:37:22", "message": "Does not match format 'date-time'"},
		{"released_on": "2026-02-30T14:37:22Z", "message": "Does not match format 'date-time'"},
	]
	every tc in cases {
		scan := _collector({"rhsa": {"CRITICAL": [_advisory("invalid-date", tc.released_on, ["CVE-2024-1234"])]}})
		expected := {_format_result(sprintf("CRITICAL.0.released_on: %s", [tc.message]))}
		assertions.assert_equal_results(release_time_cve.deny, expected) with data.rule_data__runtime__.collector_data as scan
			with input.component_name as "konflux-component-a"
			with data.rule_data.pipeline_intention as "release"
			with data.config.policy.when_ns as _now
	}
}

test_released_on_accepts_offsets_and_fractional_seconds if {
	cases := [
		{"released_on": "2026-10-03T14:37:22+02:00", "remaining": "3 days"},
		{"released_on": "2026-10-03T14:37:22.123456789Z", "remaining": "4 days"},
	]
	every tc in cases {
		scan := _collector({"rhsa": {"CRITICAL": [_advisory("recent", tc.released_on, ["CVE-2024-1234"])]}})
		expected := {_warning_result("CRITICAL", "CVE-2024-1234", "recent", tc.released_on, 30, tc.remaining)}
		assertions.assert_equal_results(release_time_cve.deny, expected) with data.rule_data__runtime__.collector_data as scan
			with input.component_name as "konflux-component-a"
			with data.rule_data.pipeline_intention as "release"
			with data.config.policy.when_ns as _now
	}
}

test_invalid_advisory_types if {
	cases := [
		{"advisories": {}, "message": "CRITICAL: Invalid type. Expected: array, given: object"},
		{"advisories": [null], "message": "CRITICAL.0: Invalid type. Expected: object, given: null"},
		{"advisories": [object.union(_advisory("valid", "2026-11-03T14:37:22Z", ["CVE-2024-1234"]), {"advisory": ""})], "message": "CRITICAL.0.advisory: String length must be greater than or equal to 1"},
		{"advisories": [object.union(_advisory("valid", "2026-11-03T14:37:22Z", ["CVE-2024-1234"]), {"advisory": 42})], "message": "CRITICAL.0.advisory: Invalid type. Expected: string, given: integer"},
		{"advisories": [_advisory("invalid-cves", "2026-08-03T14:37:22Z", {})], "message": "CRITICAL.0.cves: Invalid type. Expected: array, given: object"},
		{"advisories": [_advisory("invalid-date", null, ["CVE-2024-1234"])], "message": "CRITICAL.0.released_on: Invalid type. Expected: string, given: null"},
	]
	every tc in cases {
		scan := _collector({"rhsa": {"CRITICAL": tc.advisories}})
		assertions.assert_equal_results(release_time_cve.deny, {_format_result(tc.message)}) with data.rule_data__runtime__.collector_data as scan
			with data.rule_data.pipeline_intention as "release"
			with data.config.policy.when_ns as _now
			with input.component_name as "konflux-component-a"
	}
}

test_advisory_components_validation if {
	advisory := _advisory("RHSA-2026:52036", "2026-10-03T14:37:22Z", ["CVE-2024-8765"])
	cases := [
		{"components": null, "message": "Invalid type. Expected: array, given: null"},
		{"components": "konflux-component-b", "message": "Invalid type. Expected: array, given: string"},
		{"components": [], "message": "Array must have at least 1 items"},
	]
	every tc in cases {
		scan := _collector({"rhsa": {"CRITICAL": [object.union(advisory, {"components": tc.components})]}})
		expected := {_format_result(sprintf("CRITICAL.0.components: %s", [tc.message]))}
		assertions.assert_equal_results(release_time_cve.deny, expected) with input.component_name as "konflux-component-a"
			with data.rule_data__runtime__.collector_data as scan
			with data.rule_data.pipeline_intention as "release"
			with data.config.policy.when_ns as _now
	}
	scan := _collector({"rhsa": {"CRITICAL": [object.union(advisory, {"components": ["", 42, null]})]}})
	expected := {
		_format_result("CRITICAL.0.components.0: String length must be greater than or equal to 1"),
		_format_result("CRITICAL.0.components.1: Invalid type. Expected: string, given: integer"),
		_format_result("CRITICAL.0.components.2: Invalid type. Expected: string, given: null"),
	}
	assertions.assert_equal_results(release_time_cve.deny, expected) with data.rule_data__runtime__.collector_data as scan
		with data.rule_data.pipeline_intention as "release"
		with data.config.policy.when_ns as _now
		with input.component_name as "konflux-component-a"
}

test_advisory_with_multiple_components_is_valid if {
	advisory := object.union(
		_advisory("RHSA-2026:52036", "2026-10-03T14:37:22Z", ["CVE-2024-8765"]),
		{"components": ["konflux-component-b", "konflux-component-c"]},
	)
	scan := _collector({"rhsa": {"CRITICAL": [advisory]}})
	expected := {_warning_result("CRITICAL", "CVE-2024-8765", "RHSA-2026:52036", "2026-10-03T14:37:22Z", 30, "3 days")}
	assertions.assert_equal_results(release_time_cve.deny, expected) with data.rule_data__runtime__.collector_data as scan
		with data.rule_data.pipeline_intention as "release"
		with data.config.policy.when_ns as _now
		with input.component_name as "konflux-component-b"
}

test_cve_severity_and_rollout_metadata_before_and_after_effective_date if {
	every now in [_now, time.parse_rfc3339_ns("2027-07-02T00:00:00Z")] {
		recent := time.format([now, "UTC", "2006-01-02T15:04:05Z07:00"])
		expired := time.format([time.add_date(now, 0, 0, -30), "UTC", "2006-01-02T15:04:05Z07:00"])
		scan := _collector({"rhsa": {"CRITICAL": [
			_advisory("recent", recent, ["CVE-2024-0001"]),
			_advisory("expired", expired, ["CVE-2024-0002"]),
		]}})
		expected := {
			_warning_result("CRITICAL", "CVE-2024-0001", "recent", recent, 30, "30 days"),
			_result("CRITICAL", "CVE-2024-0002", "expired", expired, 30),
		}
		every pipeline in ["release", "production", "staging"] {
			results := release_time_cve.deny with data.rule_data__runtime__.collector_data as scan
				with data.rule_data.pipeline_intention as pipeline
				with data.config.policy.when_ns as now
				with input.component_name as "konflux-component-a"
			assertions.assert_equal_results(results, expected)
			every result in results {
				assertions.assert_equal(result.effective_on, "2027-07-01T00:00:00Z")
				assertions.assert_equal(result.collections, ["redhat", "redhat_security"])
			}
		}
	}
}

test_data_validation_rollout_metadata if {
	results := release_time_cve.deny with data.rule_data__runtime__ as {}
		with data.rule_data__configuration__.release_time_cve_leeway as {"CRITICAL": -1}
		with data.rule_data.pipeline_intention as "release"
		with input.component_name as "konflux-component-a"
	expected_collections := {
		"release_time_cve.cve_collector_data_valid": ["redhat", "redhat_security"],
		"release_time_cve.rule_data_valid": ["redhat", "redhat_security", "policy_data"],
	}
	assertions.assert_equal({result.code | some result in results}, object.keys(expected_collections))
	assertions.assert_equal(count(results), 2)
	every result in results {
		assertions.assert_equal(result.effective_on, "2027-07-01T00:00:00Z")
		assertions.assert_equal(result.collections, expected_collections[result.code])
	}
}

test_data_validation_pipeline_scope if {
	runtime_errors := {
		_format_result("data.rule_data__runtime__.collector_data is required and must be an object"),
		_format_result("input.component_name is required and must be a non-empty string"),
	}
	leeway_errors := {_leeway_result("CRITICAL: Must be greater than or equal to 0", "failure")}
	cases := [
		{"pipeline": "release", "expected": runtime_errors | leeway_errors},
		{"pipeline": "production", "expected": runtime_errors | leeway_errors},
		{"pipeline": "staging", "expected": runtime_errors | leeway_errors},
		{"pipeline": "build", "expected": leeway_errors},
		{"pipeline": null, "expected": leeway_errors},
	]
	every tc in cases {
		assertions.assert_equal_results(release_time_cve.deny, tc.expected) with data.rule_data__runtime__ as {}
			with data.rule_data__configuration__.release_time_cve_leeway as {"CRITICAL": -1}
			with data.rule_data.pipeline_intention as tc.pipeline
			with input as {}
	}
}

test_invalid_runtime_data_skipped_on_non_release_pipeline if {
	assertions.assert_empty(release_time_cve.deny) with data.rule_data__runtime__.collector_data as {"rhsa": []}
		with data.rule_data.pipeline_intention as "build"
}

test_absent_runtime_namespace if {
	assertions.assert_equal_results(release_time_cve.deny, {_format_result("data.rule_data__runtime__ is required and must be an object")}) with data.rule_data.pipeline_intention as "release"
		with input.component_name as "konflux-component-a"
}
