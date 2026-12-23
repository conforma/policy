package release.maven_repos_test

import rego.v1

import data.lib.assertions
import data.lib.sbom
import data.release.maven_repos
import data.sbom_cyclonedx

test_ec2239_maven_purl_mutations_preserve_repository_enforcement if {
	baseline := _component_results(_component_fixture)
	count({r | some r in baseline; r.code == "release.maven_repos.deny_unpermitted_urls"}) == 1

	every purl in [null, {}, 1, [], false] {
		results := _component_results(object.union(_component_fixture, {"purl": purl}))
		format := {r | some r in results; r.code == "release.maven_repos.component_purl_is_string"}
		count(format) == 1
		every result in format {
			"redhat_maven" in result.collections
			result.effective_on == "2027-03-15T00:00:00Z"
		}
	}
}

test_ec2239_cyclonedx_file_component_without_purl_is_allowed if {
	document := {
		"bomFormat": "CycloneDX",
		"specVersion": "1.6",
		"version": 1,
		"components": [{"type": "file", "name": "application.conf"}],
	}
	json.match_schema(document, sbom_cyclonedx.schema_1_6)[0] == true
	assertions.assert_empty(maven_repos.deny) with data.rule_data as mock_data
		with sbom.cyclonedx_sboms as [document]
		with sbom.spdx_sboms as []
}

test_ec2239_maven_component_controls if {
	permitted := object.union(_component_fixture, {"externalRefs": [{"type": "distribution", "url": "https://repo.maven.apache.org/maven2/"}]})
	assertions.assert_empty(_component_results(permitted))
	assertions.assert_empty(_component_results(object.remove(_component_fixture, ["externalRefs"])))
	assertions.assert_empty(_component_results(object.union(_component_fixture, {"purl": "pkg:npm/example@1"})))

	malformed := _component_results(null)
	count({r | some r in malformed; r.code == "release.maven_repos.component_purl_is_string"}) == 1
	assertions.assert_empty(maven_repos.deny) with data.rule_data as mock_data
		with sbom.cyclonedx_sboms as [{"components": []}]
		with sbom.spdx_sboms as []
}

_component_fixture := {
	"name": "example",
	"purl": "pkg:maven/org.example/example@1",
	"externalRefs": [{"type": "distribution", "url": "https://unpermitted.example/"}],
}

# Shared test helper: substitute fixtures without repeating mocks in each test.
_component_results(component) := results if {
	results := maven_repos.deny with sbom.cyclonedx_sboms as [{"components": [component]}] # regal ignore:with-outside-test-context
		with sbom.spdx_sboms as [] # regal ignore:with-outside-test-context
		with data.rule_data as mock_data # regal ignore:with-outside-test-context
}
