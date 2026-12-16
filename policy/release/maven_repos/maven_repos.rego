# METADATA
# title: All maven artifacts have known repository URLs
# description: >-
#   Each Maven package listed in an SBOM must specify the repository URL that it
#   comes from, and that URL must be present in the list of known and permitted
#   Maven repositories. If no URL is specified, the package is assumed to come
#   from Maven Central.
package release.maven_repos

import rego.v1

import data.lib
import data.lib.metadata
import data.lib.rule_data
import data.lib.sbom

# METADATA
# title: Policy data validation
# description: Ensures the required allowed_maven_repositories list is provided.
# custom:
#   short_name: policy_data_missing
#   failure_msg: Policy data is missing the required "%s" list
#   solution: >-
#     Ensure that 'allowed_maven_repositories' is defined in the rule_data
#     provided to the policy, and that it contains a list of authorized
#     repository URLs.
#   collections:
#     - redhat_maven
#     - redhat_security
#     - policy_data
deny contains result if {
	some key in _rule_data_errors
	result := lib.result_helper(rego.metadata.chain(), [key])
}

# METADATA
# title: Known Repository URLs
# description: >-
#   Each Maven package listed in an SBOM must specify the repository URL that it
#   comes from, and that URL must be present in the list of known and permitted
#   Maven repositories. If no URL is specified, the package is assumed to come
#   from Maven Central.
# custom:
#    short_name: deny_unpermitted_urls
#    failure_msg: '%s'
#    solution: >-
#      The Maven artifact originates from an untrusted or unpermitted repository.
#      To resolve this, ensure the dependency is sourced from a repository defined
#      in the 'allowed_maven_repositories' list in your policy configuration.
#      If the repository is internal, add its URL to the allowed list in rule_data.
#    effective_on: 2026-05-10T00:00:00Z
#    collections:
#      - redhat_maven
#      - redhat_security
deny contains result if {
	some err in _repo_url_errors
	result := metadata.result_helper_with_term(rego.metadata.chain(), [err.msg], err.purl)
}

# METADATA
# title: Allowed Maven repositories are a non-empty string array (v2)
# description: >-
#   The allowed_maven_repositories configuration is a non-empty array of strings.
# custom:
#   short_name: policy_data_v2
#   failure_msg: Policy data "%s" is not a non-empty array of repository strings
#   solution: Provide allowed_maven_repositories as a non-empty array of strings.
#   effective_on: 2027-03-15T00:00:00Z
#   collections:
#   - redhat_maven
#   - redhat_security
#   - policy_data
deny contains result if {
	key := "allowed_maven_repositories"
	_is_invalid_data_v2(rule_data.get(key))
	result := metadata.result_helper(rego.metadata.chain(), [key])
}

# METADATA
# title: CycloneDX component PURLs are strings when present
# description: >-
#   Each component in a CycloneDX SBOM is an object. Its optional purl field
#   contains a string when present.
# custom:
#   short_name: component_purl_is_string
#   failure_msg: 'CycloneDX component is not an object or has a non-string PURL: %v'
#   solution: Provide CycloneDX components as objects and use strings for any purl fields.
#   effective_on: 2027-03-15T00:00:00Z
#   collections:
#   - redhat_maven
#   - redhat_security
deny contains result if {
	some document in sbom.cyclonedx_sboms
	some component in document.components
	not _component_purl_is_valid(component)
	result := metadata.result_helper(rego.metadata.chain(), [component])
}

_repo_url_errors contains err if {
	some pkg in sbom.maven_packages
	source := _get_effective_url(pkg.repository_url)
	not _url_is_permitted(source)
	err := {
		"purl": pkg.purl,
		"msg": sprintf("Package %q (source: %q) is not in the permitted list", [pkg.purl, source]),
	}
}

_get_effective_url(url) := url if {
	url != ""
} else := "https://repo.maven.apache.org/maven2/"

_url_is_permitted(url) if {
	permitted := rule_data.get("allowed_maven_repositories")
	url in permitted
}

_rule_data_errors contains key if {
	key := "allowed_maven_repositories"
	data_list := rule_data.get(key)
	_is_invalid_data(data_list)
}

_is_invalid_data(val) if not is_array(val)

_is_invalid_data(val) if {
	is_array(val)
	count(val) == 0
}

_is_invalid_data_v2(value) if {
	_is_invalid_data(value)
}

_is_invalid_data_v2(value) if {
	is_array(value)
	some member in value
	not is_string(member)
}

_component_purl_is_valid(component) if {
	is_object(component)
	is_string(object.get(component, "purl", ""))
}
