package release.maven_repos_test

import data.lib.assertions
import data.lib.sbom
import data.release.maven_repos

mock_data := {"allowed_maven_repositories": [
	"https://repo.maven.apache.org/maven2/",
	"https://repo.clojars.org/",
]}

test_cyclonedx_permitted if {
	cdx_input := {"components": [{
		"purl": "pkg:maven/org.apache/log4j@2.17.1",
		"name": "log4j",
		"externalRefs": [{"type": "distribution", "url": "https://repo.maven.apache.org/maven2/"}],
	}]}

	assertions.assert_empty(maven_repos.deny) with data.rule_data as mock_data
		with sbom.cyclonedx_sboms as [cdx_input]
}

test_spdx_permitted if {
	spdx_input := {"packages": [{
		"purl": "pkg:maven/com.redhat/example@1.0",
		"name": "example",
		"externalRefs": [{
			"referenceType": "distribution",
			"referenceLocator": "https://repo.clojars.org/",
		}],
	}]}

	assertions.assert_empty(maven_repos.deny) with data.rule_data as mock_data
		with sbom.spdx_sboms as [spdx_input]
}

test_default_maven_central_pass if {
	cdx_input := {"components": [{
		"purl": "pkg:maven/org.base/no-url@1.0",
		"name": "no-url",
		"externalRefs": [],
	}]}

	assertions.assert_empty(maven_repos.deny) with data.rule_data as mock_data
		with sbom.cyclonedx_sboms as [cdx_input]
}

test_default_cdx_fail if {
	restricted_data := {"allowed_maven_repositories": ["https://internal.repo/"]}

	mock_cdx := {"components": [{
		"purl": "pkg:maven/org.base/no-url@1.0",
		"name": "no-url",
		"externalRefs": [],
	}]}

	expected_msg := sprintf("Package %q (source: %q) is not in the permitted list", [
		"pkg:maven/org.base/no-url@1.0",
		"https://repo.maven.apache.org/maven2/",
	])

	expected := {{
		"code": "release.maven_repos.deny_unpermitted_urls",
		"msg": expected_msg,
		"collections": ["redhat_maven", "redhat_security"],
		"effective_on": "2026-05-10T00:00:00Z",
		"term": "pkg:maven/org.base/no-url@1.0",
	}}

	assertions.assert_equal(maven_repos.deny, expected) with data.rule_data as restricted_data
		with sbom.cyclonedx_sboms as [mock_cdx]
}

test_spdx_default_fail if {
	mock_spdx := {"packages": [{
		"name": "no-url",
		"purl": "pkg:maven/org.base/no-url@1.0",
		"externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:maven/org.base/no-url@1.0"}],
		"downloadLocation": "NOASSERTION",
	}]}
	result := maven_repos.deny with sbom.spdx_sboms as [mock_spdx]
		with data.rule_data as {"allowed_maven_repositories": ["https://internal.repo/"]}
	count(result) > 0
}

test_missing_rule_data if {
	expected := {
		{
			"code": "release.maven_repos.policy_data_missing",
			"collections": ["redhat_maven", "redhat_security", "policy_data"],
			"effective_on": "2022-01-01T00:00:00Z",
			"msg": "Policy data is missing the required \"allowed_maven_repositories\" list",
		},
		{
			"code": "release.maven_repos.policy_data_missing_v2",
			"collections": ["redhat_maven", "redhat_security", "policy_data"],
			"effective_on": "2027-01-11T00:00:00Z",
			"msg": "Policy data \"allowed_maven_repositories\" must be a non-empty array of repository URL strings",
		},
	}
	assertions.assert_equal(maven_repos.deny, expected) with data.rule_data as {}
}

test_get_effective_url_provided if {
	url := "https://repo1.maven.org/maven2/"
	maven_repos._get_effective_url(url) == url
}

test_url_is_permitted_true if {
	mock_allowed := ["https://repo.maven.apache.org/maven2/", "https://internal.repo/"]

	maven_repos._url_is_permitted("https://internal.repo/") with data.rule_data.allowed_maven_repositories as mock_allowed
}

test_url_is_permitted_false if {
	mock_allowed := ["https://internal.repo/"]
	target_url := "https://repo.maven.apache.org/maven2/"

	not maven_repos._url_is_permitted(target_url) with data.rule_data.allowed_maven_repositories as mock_allowed
}

test_rule_data_errors_when_empty_array if {
	mock_data := {"allowed_maven_repositories": []}

	errors := maven_repos._rule_data_errors with data.rule_data as mock_data

	count(errors) == 1
}

test_cyclonedx_multiple_refs_behavior if {
	mock_cdx := {"components": [{
		"name": "multi-ref-lib",
		"purl": "pkg:maven/org.example/multi@1.0",
		"externalRefs": [
			{"type": "distribution", "url": "https://first.repo.com"},
			{"type": "artifact-repository", "url": "https://second.repo.com"},
		],
	}]}

	pkg_list := sbom.maven_packages with sbom.cyclonedx_sboms as [mock_cdx]

	count(pkg_list) == 2
	urls := {p.repository_url | some p in pkg_list}
	urls == {"https://first.repo.com", "https://second.repo.com"}
}

test_spdx_multiple_refs_behavior if {
	mock_spdx := {"packages": [{
		"name": "multi-ref-spdx",
		"purl": "pkg:maven/org.example/spdx@1.0",
		"externalRefs": [
			{"referenceType": "repository", "referenceLocator": "https://primary.repo.com"},
			{"referenceType": "distribution", "referenceLocator": "https://mirror.repo.com"},
		],
	}]}

	pkg_list := sbom.maven_packages with sbom.spdx_sboms as [mock_spdx]

	count(pkg_list) == 2
	urls := {p.repository_url | some p in pkg_list}
	urls == {"https://primary.repo.com", "https://mirror.repo.com"}
}

test_repo_url_errors_collision_from_mixed_sources if {
	mock_cdx := {"components": [{
		"name": "shared-lib",
		"purl": "pkg:maven/org.example/shared@1.0",
		"externalRefs": [{"type": "distribution", "url": "https://untrusted-cdx.com"}],
	}]}

	mock_spdx := {"packages": [{
		"name": "shared-lib",
		"purl": "pkg:maven/org.example/shared@1.0",
		"externalRefs": [{"referenceType": "repository", "referenceLocator": "https://untrusted-spdx.com"}],
	}]}

	expected := {
		{
			"code": "release.maven_repos.deny_unpermitted_urls",
			"effective_on": "2026-05-10T00:00:00Z",
			"collections": ["redhat_maven", "redhat_security"],
			"msg": "Package \"pkg:maven/org.example/shared@1.0\" (source: \"https://untrusted-cdx.com\") is not in the permitted list",
			"term": "pkg:maven/org.example/shared@1.0",
		},
		{
			"code": "release.maven_repos.deny_unpermitted_urls",
			"effective_on": "2026-05-10T00:00:00Z",
			"collections": ["redhat_maven", "redhat_security"],
			"msg": "Package \"pkg:maven/org.example/shared@1.0\" (source: \"https://untrusted-spdx.com\") is not in the permitted list",
			"term": "pkg:maven/org.example/shared@1.0",
		},
	}

	result := maven_repos.deny with sbom.cyclonedx_sboms as [mock_cdx]
		with sbom.spdx_sboms as [mock_spdx]
		with data.rule_data as mock_data

	assertions.assert_equal(expected, result)
}

test_repo_url_errors_mixed_permitted_and_unpermitted if {
	mock_cdx := {"components": [{
		"name": "shared-lib",
		"purl": "pkg:maven/org.example/shared@1.0",
		"externalRefs": [{"type": "distribution", "url": "https://repo.maven.apache.org/maven2/"}],
	}]}

	mock_spdx := {"packages": [{
		"name": "shared-lib",
		"purl": "pkg:maven/org.example/shared@1.0",
		"externalRefs": [{"referenceType": "repository", "referenceLocator": "https://untrusted-spdx.com"}],
	}]}

	expected := {{
		"code": "release.maven_repos.deny_unpermitted_urls",
		"effective_on": "2026-05-10T00:00:00Z",
		"collections": ["redhat_maven", "redhat_security"],
		"msg": "Package \"pkg:maven/org.example/shared@1.0\" (source: \"https://untrusted-spdx.com\") is not in the permitted list",
		"term": "pkg:maven/org.example/shared@1.0",
	}}

	result := maven_repos.deny with sbom.cyclonedx_sboms as [mock_cdx]
		with sbom.spdx_sboms as [mock_spdx]
		with data.rule_data as mock_data

	assertions.assert_equal(expected, result)
}

test_ec2239_maven_repository_members_must_be_strings if {
	every allowed in [[1], [{}], [null], [[]], ["https://permitted.example/", false]] {
		results := maven_repos.deny with data.rule_data as {"allowed_maven_repositories": allowed}
			with sbom.cyclonedx_sboms as []
			with sbom.spdx_sboms as []
		assertions.assert_equal_results(results, {{
			"code": "release.maven_repos.policy_data_missing_v2",
			"msg": "Policy data \"allowed_maven_repositories\" must be a non-empty array of repository URL strings",
		}})
	}
}

test_ec2239_maven_repository_root_and_valid_controls if {
	every allowed in [null, "repository", {}, []] {
		results := maven_repos.deny with data.rule_data as {"allowed_maven_repositories": allowed}
			with sbom.cyclonedx_sboms as []
			with sbom.spdx_sboms as []
		count({r | some r in results; r.code == "release.maven_repos.policy_data_missing"}) == 1
		count({r | some r in results; r.code == "release.maven_repos.policy_data_missing_v2"}) == 1
	}
}

test_ec2239_maven_repository_valid_control if {
	assertions.assert_empty(maven_repos.deny) with data.rule_data as mock_data
		with sbom.cyclonedx_sboms as []
		with sbom.spdx_sboms as []
}
