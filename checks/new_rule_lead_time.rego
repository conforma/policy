package checks

import rego.v1

nanoseconds_per_day := 86400000000000

_rule_path_parts(path) := split(path, ".") if {
	is_string(path)
}

_rule_path_parts(path) := [term.value | some term in path] if {
	is_array(path)
}

_eligible_rules(report) := {rule |
	some namespace_files in policy_rule_files(report.namespaces)
	some file in namespace_files.files
	some annotation in report.annotations

	annotation.location.file == file
	annotation.annotations.scope == "rule"
	rule_path_parts := _rule_path_parts(annotation.path)
	rule_path_parts[count(rule_path_parts) - 1] in {"deny", "warn"}

	rule := {
		"key": sprintf("%s.%s", [
			namespace_files.namespace,
			annotation.annotations.custom.short_name,
		]),
		"annotation": annotation,
	}
}

_eligible_rule_keys(report) := {rule.key |
	some rule in _eligible_rules(report)
}

_new_rules(before, current) := {rule |
	some rule in _eligible_rules(current)
	not rule.key in _eligible_rule_keys(before)
}

new_rule_lead_time_violation contains msg if {
	some rule in _new_rules(input.before, input.current)

	custom := object.get(rule.annotation.annotations, "custom", {})
	effective_on := object.get(custom, "effective_on", "")
	effective_on == ""

	# regal ignore:line-length
	msg := sprintf(
		"ERROR: new rule %s at %s:%d is missing effective_on; it must be at least %d days in the future",
		[
			rule.key,
			rule.annotation.location.file,
			rule.annotation.location.row,
			input.lead_days,
		],
	)
}

new_rule_lead_time_violation contains msg if {
	some rule in _new_rules(input.before, input.current)

	custom := object.get(rule.annotation.annotations, "custom", {})
	effective_on := object.get(custom, "effective_on", "")
	effective_on != ""
	not time.parse_rfc3339_ns(effective_on)

	msg := sprintf(
		"ERROR: new rule %s at %s:%d has invalid effective_on %q; it must be an RFC3339 timestamp at least %d days in the future",
		[
			rule.key,
			rule.annotation.location.file,
			rule.annotation.location.row,
			effective_on,
			input.lead_days,
		],
	)
}

new_rule_lead_time_violation contains msg if {
	some rule in _new_rules(input.before, input.current)

	custom := object.get(rule.annotation.annotations, "custom", {})
	effective_on := object.get(custom, "effective_on", "")
	effective_on != ""
	effective_on_ns := time.parse_rfc3339_ns(effective_on)
	effective_on_ns < input.now_ns + (input.lead_days * nanoseconds_per_day)

	msg := sprintf(
		"ERROR: new rule %s at %s:%d has effective_on %s; it must be at least %d days in the future",
		[
			rule.key,
			rule.annotation.location.file,
			rule.annotation.location.row,
			effective_on,
			input.lead_days,
		],
	)
}
