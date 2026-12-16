package cve_test

import rego.v1

import data.cve
import data.lib.assertions

test_ec2239_severity_mutation_preserves_each_cve_channel if {
	codes := {
		"warn_cve_security_levels": "cve.cve_warnings",
		"restrict_cve_security_levels": "cve.cve_blockers",
		"warn_unpatched_cve_security_levels": "cve.unpatched_cve_warnings",
		"restrict_unpatched_cve_security_levels": "cve.unpatched_cve_blockers",
	}
	every key, patched in cve._levels_keys_patched {
		config := _payload_configuration(key)
		vuln := _payload_vulnerability(patched)
		baseline := _payload_results(vuln, config)
		codes[key] in {r.code | some r in (baseline.deny | baseline.warn)}
		count({r | some r in baseline.deny; r.code == "cve.clair_vulnerability_fields"}) == 0

		# G05 changes only the normalized severity, keeping report discovery and selection intact.
		mutated := _payload_results(object.union(vuln, {"normalized_severity": 1}), config)
		format := {r | some r in mutated.deny; r.code == "cve.clair_vulnerability_fields"}
		count(format) == 1
		every result in format {
			result.effective_on == "2027-03-15T00:00:00Z"
			"redhat_security" in result.collections
		}
		count({r | some r in mutated.deny; r.code == "cve.cve_results_found"}) == 0
	}
}

test_ec2239_well_formed_warning_hits_remain_non_blocking if {
	every key in ["warn_cve_security_levels", "warn_unpatched_cve_security_levels"] {
		baseline := _payload_results(_payload_vulnerability(cve._levels_keys_patched[key]), _payload_configuration(key))
		assertions.assert_empty(baseline.deny)
		count(baseline.warn) == 1
	}
}

test_ec2239_fixed_state_mutations_cannot_hide_unpatched_cves if {
	every key in ["warn_unpatched_cve_security_levels", "restrict_unpatched_cve_security_levels"] {
		config := _payload_configuration(key)
		vuln := _payload_vulnerability(false)
		baseline := _payload_results(vuln, config)
		count(baseline.deny | baseline.warn) == 1

		every fixed in [null, 1, false, {}, []] {
			mutated := _payload_results(object.union(vuln, {"fixed_in_version": fixed}), config)
			count({r | some r in mutated.deny; r.code == "cve.clair_vulnerability_fields"}) == 1
		}

		missing := _payload_results(object.remove(vuln, ["fixed_in_version"]), config)
		count(missing.deny | missing.warn) == 1
		patched := _payload_results(object.union(vuln, {"fixed_in_version": "1.2.3"}), config)
		assertions.assert_empty(patched.deny | patched.warn)
	}
}

test_ec2239_cve_payload_type_and_disabled_controls if {
	config := _payload_configuration("restrict_cve_security_levels")
	every severity in [null, false, {}, []] {
		results := _payload_results(object.union(_payload_vulnerability(true), {"normalized_severity": severity}), config)
		count({r | some r in results.deny; r.code == "cve.clair_vulnerability_fields"}) == 1
	}
	malformed := _payload_results(1, config)
	count({r | some r in malformed.deny; r.code == "cve.clair_vulnerability_fields"}) == 1
	missing := _payload_results(object.remove(_payload_vulnerability(true), ["normalized_severity"]), config)
	assertions.assert_empty(missing.deny | missing.warn)

	disabled := _payload_results({"normalized_severity": 1}, _payload_disabled_configuration)
	assertions.assert_empty(disabled.deny | disabled.warn)
}

test_ec2239_no_clair_report_payload_errors if {
	assertions.assert_empty(cve._clair_payload_errors) with cve._cve_scan_reports as []
}

test_ec2239_clair_field_failures_explain_the_violation if {
	cases := [
		{
			"vulnerability": object.union(_payload_vulnerability(false), {"normalized_severity": 1}),
			"message": "Clair vulnerability \"CVE-EC2239\" has a non-string normalized_severity",
		},
		{
			"vulnerability": object.union(_payload_vulnerability(false), {"fixed_in_version": null}),
			"message": "Clair vulnerability \"CVE-EC2239\" has a non-string fixed_in_version",
		},
		{
			"vulnerability": 1,
			"message": "Clair vulnerability record is not an object",
		},
	]
	every tc in cases {
		results := _payload_results(tc.vulnerability, _payload_configuration("restrict_unpatched_cve_security_levels"))
		assertions.assert_equal_results(
			{{
				"code": "cve.clair_vulnerability_fields",
				"msg": tc.message,
			}},
			results.deny,
		)
		assertions.assert_empty(results.warn)
	}
}

_payload_configuration(key) := object.union(_payload_disabled_configuration, {key: ["critical"]})

_payload_disabled_configuration := {
	"warn_cve_security_levels": [],
	"restrict_cve_security_levels": [],
	"warn_unpatched_cve_security_levels": [],
	"restrict_unpatched_cve_security_levels": [],
}

_payload_vulnerability(patched) := {
	"name": "CVE-EC2239",
	"normalized_severity": "Critical",
	"fixed_in_version": _payload_fixed_version(patched),
}

_payload_fixed_version(true) := "1.2.3"

_payload_fixed_version(false) := ""

# Exercise the real REPORTS -> manifest -> blob discovery path with both provenance formats.
# Shared test helper: substitute fixtures without repeating mocks in each test.
_payload_results(vuln, config) := results if {
	blobs := {"registry.io/repository/image@sha256:report_blob_digest": json.marshal({"vulnerabilities": {"one": vuln}})}
	results := {"deny": cve.deny, "warn": cve.warn} with input.attestations as _with_vuln_attestations # regal ignore:with-outside-test-context
		with input.image.ref as "registry.io/repository/image@sha256:image_digest" # regal ignore:with-outside-test-context
		with ec.oci.image_manifest as _mock_image_manifest # regal ignore:with-outside-test-context
		with ec.oci.blob as _mock_blob # regal ignore:with-outside-test-context
		with data.cve_test._blobs as blobs # regal ignore:with-outside-test-context
		with data.rule_data as config # regal ignore:with-outside-test-context
}
