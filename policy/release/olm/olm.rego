#
# METADATA
# title: OLM
# description: >-
#   Checks for Operator Lifecycle Manager (OLM) bundles.
#
package olm

import rego.v1

import data.lib
import data.lib.image
import data.lib.json as j
import data.lib.metadata
import data.lib.oci
import data.lib.rule_data

manifestv1 := "operators.operatorframework.io.bundle.manifests.v1"

# METADATA
# title: ClusterServiceVersion semver format
# description: >-
#   Check the `spec.version` value in the ClusterServiceVersion manifest of the OLM bundle uses a
#   properly formatted semver.
# custom:
#   short_name: csv_semver_format
#   failure_msg: 'The ClusterServiceVersion spec.version, %q, is not a valid semver'
#   solution: >-
#     Update the ClusterServiceVersion manifest of the OLM bundle to set the spec.version value to
#     a valid semver.
#   collections:
#   - redhat
#   - redhat_security
#
deny contains result if {
	some manifest in _csv_manifests
	version := object.get(manifest, ["spec", "version"], "<MISSING>")
	not semver.is_valid(version)
	result := metadata.result_helper(rego.metadata.chain(), [version])
}

# METADATA
# title: Unpinned images in OLM bundle
# description: >-
#   Check the OLM bundle image for the presence of unpinned image references.
#   Unpinned image pull references are references to images found in
#   link:https://osbs.readthedocs.io/en/latest/users.html#pullspec-locations[varying
#   locations] that do not contain a digest -- uniquely identifying the version of
#   the image being pulled.
# custom:
#   short_name: unpinned_references
#   failure_msg: The %q image reference is not pinned at %s.
#   solution: >-
#     Update the OLM bundle replacing the unpinned image reference with pinned image
#     reference. Pinned image reference contains the image digest.
#   collections:
#   - redhat
#   - redhat_security
#
deny contains result if {
	some manifest in _csv_manifests

	some i in all_image_ref(manifest)
	i.ref.digest == "" # unpinned image references have no digest

	result := metadata.result_helper_with_term(rego.metadata.chain(), [image.str(i.ref), i.path], image.str(i.ref))
}

# METADATA
# title: Feature annotations have expected value
# description: >-
#   Check the feature annotations in the ClusterServiceVersion manifest of the OLM bundle. All of
#   required feature annotations must be present and set to either the string `"true"` or the string
#   `"false"`. The list of feature annotations can be customize via the
#   `required_olm_features_annotations` rule data.
# custom:
#   short_name: feature_annotations_format
#   failure_msg: The annotation %q is either missing or has an unexpected value
#   solution: >-
#     Update the ClusterServiceVersion manifest of the OLM bundle to set the feature annotations
#     to the expected value.
#   collections:
#   - redhat
#
deny contains result if {
	some manifest in _csv_manifests
	some annotation in rule_data.get("required_olm_features_annotations")
	value := object.get(manifest.metadata.annotations, annotation, "")
	not value in {"true", "false"}
	result := metadata.result_helper_with_term(rego.metadata.chain(), [annotation], annotation)
}

# METADATA
# title: Subscription annotation has expected value
# description: >-
#   Check the value of the operators.openshift.io/valid-subscription annotation from the
#   ClusterServiceVersion manifest is in the expected format, i.e. JSON encoded non-empty array of
#   strings.
# custom:
#   short_name: subscriptions_annotation_format
#   failure_msg: "%s"
#   solution: >-
#     Update the ClusterServiceVersion manifest of the OLM bundle to set the subscription
#     annotation to the expected value.
#   collections:
#   - redhat
#   effective_on: 2024-04-18T00:00:00Z
#
deny contains result if {
	some e in _subscriptions_errors
	result := metadata.result_helper_with_severity(rego.metadata.chain(), [e.message], e.severity)
}

# METADATA
# title: Required OLM feature annotations list provided
# description: >-
#   Confirm the `required_olm_features_annotations` rule data was provided, since it's
#   required by the policy rules in this package.
# custom:
#   short_name: required_olm_features_annotations_provided
#   failure_msg: "%s"
#   collections:
#   - redhat
#   - policy_data
#
deny contains result if {
	some e in _rule_data_errors
	result := metadata.result_helper_with_severity(rego.metadata.chain(), [e.message], e.severity)
}

# METADATA
# title: Required OLM feature annotations list provided (v2)
# description: >-
#   Confirm the `required_olm_features_annotations` and `allowed_olm_image_registry_prefixes`
#   rule data was provided, since it's required by the policy rules in this package.
#   Unlike required_olm_features_annotations_provided, a present value of the wrong type
#   (for example a scalar or a string containing JSON text) is rejected instead of silently
#   skipping the check.
# custom:
#   short_name: required_olm_features_annotations_provided_v2
#   failure_msg: "%s"
#   collections:
#   - redhat
#   - policy_data
#   effective_on: 2027-01-11T00:00:00Z
#
deny contains result if {
	some e in _rule_data_errors_v2
	result := metadata.result_helper_with_severity(rego.metadata.chain(), [e.message], e.severity)
}

# METADATA
# title: Unpinned images in input snapshot
# description: >-
#   Check the input snapshot for the presence of unpinned image references.
#   Unpinned image pull references are references to images
#   that do not contain a digest -- uniquely identifying the version of
#   the image being pulled.
# custom:
#   short_name: unpinned_snapshot_references
#   pipeline_intention:
#   - release
#   - production
#   - staging
#   failure_msg: The %q image reference is not pinned in the input snapshot.
#   solution: >-
#     Update the input snapshot replacing the unpinned image reference with pinned image
#     reference. Pinned image reference contains the image digest.
#   collections:
#   - redhat
#   - redhat_security
#   effective_on: 2024-08-15T00:00:00Z
#
deny contains result if {
	metadata.pipeline_intention_match(rego.metadata.chain())

	input_image = image.parse(input.image.ref)
	components := input.snapshot.components
	some component in components
	parsed_image := image.parse(component.containerImage)
	parsed_image.repo == input_image.repo
	parsed_image.digest == "" # unpinned image references have no digest

	result := metadata.result_helper_with_term(rego.metadata.chain(), [image.str(parsed_image)], image.str(parsed_image))
}

# METADATA
# title: Unpinned related images for a component
# description: >-
#   Check the input image for the presence of related images.
#   Ensure all related image references include a digest.
# custom:
#   short_name: unpinned_related_images
#   pipeline_intention:
#   - release
#   - production
#   - staging
#   failure_msg: "%d related images are not pinned with a digest: %s."
#   solution: >-
#     Update the related images replacing the unpinned image reference
#     with pinned image reference. Pinned image reference contains the image digest
#   collections:
#   - redhat
#   - redhat_security
#
deny contains result if {
	metadata.pipeline_intention_match(rego.metadata.chain())

	unpinned_related_images := [related |
		some related in _related_images_not_in_snapshot

		# If the image ref is not pinned this will be an empty string
		related.digest == ""
	]

	# If any are unpinned we produce the violation
	count(unpinned_related_images) > 0

	unpinned_refs := [_image_ref(r) | some r in unpinned_related_images]

	result := metadata.result_helper(rego.metadata.chain(), [count(unpinned_related_images), concat(", ", unpinned_refs)])
}

# METADATA
# title: Unable to access related images for a component
# description: >-
#   Check the input image for the presence of related images.
#   Ensure that all images are accessible.
# custom:
#   short_name: inaccessible_related_images
#   pipeline_intention:
#   - release
#   - production
#   - staging
#   failure_msg: The %q related image reference is not accessible.
#   solution: >-
#     Ensure all related images are available. The related images are defined by
#     an file containing a json array attached to the validated image. The digest
#     of the attached file is pulled from the RELATED_IMAGES_DIGEST result.
#   collections:
#   - redhat
#   effective_on: 2025-03-10T00:00:00Z
#
deny contains result if {
	metadata.pipeline_intention_match(rego.metadata.chain())

	some unmatched_image in _related_images_not_in_snapshot
	unmatched_ref := _image_ref(unmatched_image)

	# Add a check here to ensure unmatched_ref is not empty or malformed
	unmatched_ref != ""

	not ec.oci.descriptor(unmatched_ref)

	result := metadata.result_helper_with_term(rego.metadata.chain(), [unmatched_ref], unmatched_ref)
}

# METADATA
# title: Related images references are from allowed registries
# description: >-
#   Each image indicated as a related image should match an entry in the list of prefixes
#   defined by the rule data key `allowed_olm_image_registry_prefixes` in your policy configuration.
# custom:
#   short_name: allowed_registries_related
#   failure_msg: The %q related image reference is not from an allowed registry.
#   solution: >-
#     Use image from an allowed registry, or modify your
#     xref:cli:ROOT:configuration.adoc#_data_sources[policy configuration] to include additional registry prefixes.
#   collections:
#   - redhat
#   - redhat_security
#   effective_on: 2025-04-15T00:00:00Z
#
deny contains result if {
	# The presence of expected rule_data verified in _rule_data_errors
	allowed_olm_image_registry_prefixes := rule_data.get("allowed_olm_image_registry_prefixes")

	# Parse manifests from snapshot
	some related_images in _related_images(input.image)

	some img in related_images
	not _image_registry_allowed(img.repo, allowed_olm_image_registry_prefixes)

	img_str := image.str(img)

	result := metadata.result_helper_with_term(rego.metadata.chain(), [img_str], img.repo)
}

# METADATA
# title: Unmapped images in OLM bundle
# description: >-
#   Check the OLM bundle image for the presence of unmapped image references.
#   Unmapped image pull references are references to images found in
#   link:https://osbs.readthedocs.io/en/latest/users.html#pullspec-locations[varying
#   locations] that are either not in the RPA about to be released or not accessible
#   already.
# custom:
#   short_name: unmapped_references
#   pipeline_intention:
#   - release
#   - production
#   - staging
#   failure_msg: The %q CSV image reference is not in the snapshot or accessible.
#   solution: >-
#     Add the missing image to the snapshot or check if the CSV pullspec
#     is valid and accessible.
#   collections:
#   - redhat
#   effective_on: 2024-08-15T00:00:00Z
deny contains result if {
	metadata.pipeline_intention_match(rego.metadata.chain())

	snapshot_components := input.snapshot.components
	component_images_digests := [component_image.digest |
		some component in snapshot_components
		component_image := image.parse(component.containerImage)
	]

	some manifest in _csv_manifests
	all_image_refs := all_image_ref(manifest)
	unmatched_image_refs := [image |
		some image in all_image_refs
		not image.ref.digest in component_images_digests
	]

	some unmatched_image in unmatched_image_refs

	# Use descriptor (HEAD request) instead of image_manifest to avoid platform resolution failures on multi-arch indexes.
	not ec.oci.descriptor(image.str(unmatched_image.ref))

	# regal ignore:line-length
	result := metadata.result_helper_with_term(rego.metadata.chain(), [image.str(unmatched_image.ref)], image.str(unmatched_image.ref))
}

# METADATA
# title: Images referenced by OLM bundle are from allowed registries
# description: >-
#   Each image referenced by the OLM bundle should match an entry in the list of prefixes
#   defined by the rule data key `allowed_olm_image_registry_prefixes` in your policy configuration.
# custom:
#   short_name: allowed_registries
#   failure_msg: The %q CSV image reference is not from an allowed registry.
#   solution: >-
#     Use image from an allowed registry, or modify your
#     xref:cli:ROOT:configuration.adoc#_data_sources[policy configuration] to include additional registry prefixes.
#   collections:
#   - redhat
#   - redhat_security
#   effective_on: 2024-09-01T00:00:00Z
#
deny contains result if {
	# The presence of expected rule_data verified in _rule_data_errors
	allowed_olm_image_registry_prefixes := rule_data.get("allowed_olm_image_registry_prefixes")

	# Parse manifests from snapshot
	some csv_manifest in _csv_manifests

	# Parse image references from each manifest
	all_csv_images := all_image_ref(csv_manifest)

	some img in all_csv_images
	not _image_registry_allowed(img.ref.repo, allowed_olm_image_registry_prefixes)

	img_str := image.str(img.ref)

	result := metadata.result_helper_with_term(rego.metadata.chain(), [img_str], img.ref.repo)
}

# METADATA
# title: OLM bundle images are not multi-arch
# description: >-
#   OLM bundle images should be built for a single architecture. They should
#   not be OCI image indexes nor should they be Docker v2s2 manifest lists.
# custom:
#   short_name: olm_bundle_multi_arch
#   failure_msg: The %q bundle image is a multi-arch reference.
#   solution: >-
#     Rebuild your bundle image using a single architecture (e.g.
#     `linux/amd64`). Do not create an image index for the OLM bundle.
#   collections:
#   - redhat
#   effective_on: 2025-5-01T00:00:00Z
deny contains result if {
	# If we have a CSV manifest, ensure that the input image is not an image index
	count(_csv_manifests) > 0
	image.is_image_index(input.image.ref)

	result := metadata.result_helper_with_term(rego.metadata.chain(), [input.image.ref], input.image.ref)
}

# METADATA
# title: OLM bundle image manifests contain only allowed resource kinds
# description: >-
#   Every manifest in an OLM bundle must be of an allowed resource kind,
#   as defined by the rule data key `allowed_olm_resource_kinds`.
# custom:
#   short_name: allowed_resource_kinds
#   failure_msg: The %q manifest kind is not in the list of OLM allowed resource kinds.
#   solution: >-
#     Remove any unsupported OLM resource kinds in the bundle manifests.
#   collections:
#   - redhat
#   - redhat_security
deny contains result if {
	some path, manifest in input.image.files

	# Only consider files in the manifests directory (as defined by OLM label)
	manifest_dir := input.image.config.Labels[manifestv1]
	startswith(path, manifest_dir)

	not manifest.kind in rule_data.get("allowed_olm_resource_kinds")

	result := metadata.result_helper_with_term(rego.metadata.chain(), [manifest.kind], manifest.kind)
}

# METADATA
# title: NetworkPolicy RBAC present in OLM bundle
# description: >-
#   Operators are required to manage the network policies of their operands.
#   This rule applies when the ClusterServiceVersion grants permission to create
#   a workload resource. It verifies that these bundles request sufficient RBAC permissions
#   to manage NetworkPolicy lifecycle (create, delete, and update/patch) for
#   networking.k8s.io/networkpolicies in their ClusterServiceVersion.
#   Bundles whose operator name and major.minor version are listed in the
#   `operator_network_policy_rbac_exceptions` rule data key are exempt from this
#   requirement.
# custom:
#   short_name: required_network_policy_rbac_for_operands
#   failure_msg: >-
#     Operator %q version %q is missing required NetworkPolicy RBAC
#     (networking.k8s.io/networkpolicies with create, delete, and update/patch)
#   solution: >-
#     Add a rule granting create, delete, and update/patch on networking.k8s.io/networkpolicies
#     to the ClusterServiceVersion clusterPermissions or permissions, or add the operator name
#     and its major.minor version to the operator_network_policy_rbac_exceptions rule data key.
#   collections:
#   - redhat
#   - redhat_security
#   rule_data_fields:
#   - operator_network_policy_rbac_exceptions
#   effective_on: 2026-08-07T00:00:00Z
deny contains result if {
	some manifest in _csv_manifests
	_manages_workloads(manifest)
	not _network_policy_rbac_excepted(manifest)
	not _has_network_policy_rbac(manifest)
	result := metadata.result_helper(rego.metadata.chain(), [_operator_package_name, manifest.spec.version])
}

_operator_package_name := input.image.config.Labels["operators.operatorframework.io.bundle.package.v1"]

_major_minor_version(ver) := mm if {
	parts := split(ver, ".")
	count(parts) >= 2
	mm := concat(".", [parts[0], parts[1]])
}

_network_policy_rbac_excepted(manifest) if {
	exceptions := rule_data.get("operator_network_policy_rbac_exceptions")
	version := _major_minor_version(manifest.spec.version)
	version in exceptions[_operator_package_name]
}

_workload_resources := [
	["apps", "deployments"],
	["apps", "statefulsets"],
	["apps", "daemonsets"],
	["apps", "replicasets"],
	["apps.openshift.io", "deploymentconfigs"],
	["batch", "jobs"],
	["batch", "cronjobs"],
	["", "pods"],
	["", "replicationcontrollers"],
]

_manages_workloads(manifest) if {
	permissions := array.concat(
		object.get(manifest, ["spec", "install", "spec", "permissions"], []),
		object.get(manifest, ["spec", "install", "spec", "clusterPermissions"], []),
	)
	some permission in permissions
	some rule in object.get(permission, "rules", [])
	_matches_workload_permission(object.get(rule, "verbs", []), "create")
	some pair in _workload_resources
	_matches_workload_permission(object.get(rule, "apiGroups", []), pair[0])
	_matches_workload_permission(object.get(rule, "resources", []), pair[1])
}

_matches_workload_permission(values, expected) if {
	expected in values
}

_matches_workload_permission(values, _) if {
	"*" in values
}

_has_network_policy_rbac(manifest) if {
	some perm in manifest.spec.install.spec.clusterPermissions
	some rule in perm.rules
	_is_network_policy_rule(rule)
}

_has_network_policy_rbac(manifest) if {
	some perm in manifest.spec.install.spec.permissions
	some rule in perm.rules
	_is_network_policy_rule(rule)
}

_is_network_policy_rule(rule) if {
	_matches_api_group(rule.apiGroups)
	_matches_resource(rule.resources)
	_has_lifecycle_verbs(rule.verbs)
}

_matches_api_group(groups) if {
	"networking.k8s.io" in groups
}

_matches_api_group(groups) if {
	"*" in groups
}

_matches_resource(resources) if {
	"networkpolicies" in resources
}

_matches_resource(resources) if {
	"*" in resources
}

_has_lifecycle_verbs(verbs) if {
	"*" in verbs
}

_has_lifecycle_verbs(verbs) if {
	"create" in verbs
	"delete" in verbs
	"update" in verbs
}

_has_lifecycle_verbs(verbs) if {
	"create" in verbs
	"delete" in verbs
	"patch" in verbs
}

_name(o) := n if {
	n := o.name
} else := "unnamed"

_related_images_not_in_snapshot := [related_image.ref |
	snapshot_components := input.snapshot.components
	component_images_digests := [component_image.digest |
		some component in snapshot_components
		component_image := image.parse(component.containerImage)
	]

	some related_image in _related_images(input.image)
	not related_image.ref.digest in component_images_digests
]

# Extracts the related images attached to the image. The RELATED_IMAGES_DIGEST result
# contains the digest of a referring image manifest containing the related image json
# array. We need to find the blob sha in order to download the related images.
_related_images(tested_image) := [e |
	imgs := [r |
		input_image := image.parse(tested_image.ref)

		some related in lib.results_named(_related_images_result_name)
		result_digest := object.union(input_image, {"digest": sprintf("%s", [trim_space(related.value)])})
		related_image_ref := image.str(result_digest)
		related_image_manifest := ec.oci.image_manifest(related_image_ref)

		some layer in related_image_manifest.layers
		layer.mediaType == _related_images_oci_mime_type
		related_image_blob := object.union(input_image, {"digest": layer.digest})
		related_image_blob_ref := image.str(related_image_blob)

		raw_related_images := oci.parsed_blob(related_image_blob_ref)

		some related_ref in raw_related_images
		r := {
			"path": "relatedImage",
			"ref": image.parse(related_ref),
		}
	]
	some i in imgs

	e := {"ref": i.ref, "path": i.path}
]

# Finds all image references and their locations (paths). Returns all image
# references (parsed into components) found in locations as specified by:
# regal ignore:line-length
# https://github.com/containerbuildsystem/operator-manifest/blob/f24cd9374f5ad9fed04f47701acffa16837d940e/README.md#pull-specifications
# and https://osbs.readthedocs.io/en/latest/users.html#pullspec-locations
all_image_ref(manifest) := [e |
	# NOTE: use comprehensions in here, trying to set a value for `imgs` that
	# could be undefined will lead to the whole block being undefined, i.e.
	# don't do:
	# [
	#	{
	#      "path": "manifest.metadata.annotations.containerImage",
	#      "ref":image.parse(manifest.metadata.annotations.containerImage)
	#   }
	# ]
	# as the components of manifest.metadata.annotations.containerImage could be undefined!
	some imgs in [
		[r |
			# regal ignore:prefer-snake-case
			some i, related in manifest.spec.relatedImages
			r := {"path": sprintf("spec.relatedImages[%d].image", [i]), "ref": image.parse(related.image)}
		],
		[r |
			# regal ignore:prefer-snake-case
			manifest.metadata.annotations.containerImage
			r := {
				"path": "annotations.containerImage",
				"ref": image.parse(manifest.metadata.annotations.containerImage),
			}
		],
		[r |
			some values in walk(manifest)
			some key, val in values.metadata.annotations
			some annotation in regex.split(`(,|;|\n|\s+)`, val)
			ref := image.parse(trim_space(annotation))
			ref.repo # ones that are parsed as image reference, detected by having "repo" property set
			r := {"path": sprintf("annotations[%q]", [key]), "ref": ref}
		],
		[r |
			some d, deployment in manifest.spec.install.spec.deployments
			some c, container in deployment.spec.template.spec.containers
			ref := image.parse(container.image)
			r := {
				"path": sprintf(
					"spec.install.spec.deployments[%d (%q)].spec.template.spec.containers[%d (%q)].image",
					[d, _name(deployment), c, _name(container)],
				),
				"ref": ref,
			}
		],
		[r |
			some d, deployment in manifest.spec.install.spec.deployments

			# regal ignore:prefer-snake-case
			some c, initContainer in deployment.spec.template.spec.initContainers
			ref := image.parse(initContainer.image)
			r := {
				"path": sprintf(
					"spec.install.spec.deployments[%d (%q)].spec.template.spec.initContainers[%d (%q)].image",
					[d, _name(deployment), c, _name(initContainer)],
				),
				"ref": ref,
			}
		],
		[r |
			some d, deployment in manifest.spec.install.spec.deployments
			some c, container in deployment.spec.template.spec.containers
			some e in container.env
			startswith(e.name, "RELATED_IMAGE_")
			ref := image.parse(e.value)
			r := {
				"path": sprintf(
					"spec.install.spec.deployments[%d (%q)].spec.template.spec.containers[%d (%q)].env[%q]",
					[d, _name(deployment), c, _name(container), e.name],
				),
				"ref": ref,
			}
		],
		[r |
			some d, deployment in manifest.spec.install.spec.deployments

			# regal ignore:prefer-snake-case
			some c, initContainer in deployment.spec.template.spec.initContainers
			some e in initContainer.env
			startswith(e.name, "RELATED_IMAGE_")
			ref := image.parse(e.value)
			r := {
				"path": sprintf(
					"spec.install.spec.deployments[%d (%q)].spec.template.spec.initContainers[%d (%q)].env[%q]",
					[d, _name(deployment), c, _name(initContainer), e.name],
				),
				"ref": ref,
			}
		],
	]
	some i in imgs

	e := {"ref": i.ref, "path": i.path}
]

# Returns the ClusterServiceVersion manifests found in the OLM bundle.
_csv_manifests contains manifest if {
	manifest_dir := input.image.config.Labels[manifestv1]

	some path, manifest in input.image.files

	# only consider files in the manifest path as determined by the OLM manifest v1 label
	startswith(path, manifest_dir)

	# only consider this API prefix, disregard the version
	# regal ignore:prefer-snake-case
	startswith(manifest.apiVersion, "operators.coreos.com/")

	# only consider CSV manifests
	manifest.kind == "ClusterServiceVersion"
}

# Verify allowed_olm_image_registry_prefixes & required_olm_features_annotations are non-empty list of strings
_rule_data_errors contains error if {
	some rule_data_key in _rule_data_keys
	some e in j.validate_schema(rule_data.get(rule_data_key), _rule_data_schema)
	error := {
		"message": sprintf("Rule data %s has unexpected format: %s", [rule_data_key, e.message]),
		"severity": e.severity,
	}
}

# _rule_data_errors_v2 mirrors _rule_data_errors but validates the values as
# native rule data: a present scalar value is reported as a format violation
# instead of raising a builtin error that suppresses the result, and a string
# is never interpreted as serialized JSON.
_rule_data_errors_v2 contains error if {
	some rule_data_key in _rule_data_keys
	some e in j.validate_schema_native(rule_data.get(rule_data_key), _rule_data_schema)
	error := {
		"message": sprintf("Rule data %s has unexpected format: %s", [rule_data_key, e.message]),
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

_rule_data_keys := [
	"required_olm_features_annotations",
	"allowed_olm_image_registry_prefixes",
]

_subscriptions_errors contains error if {
	some manifest in _csv_manifests
	not manifest.metadata.annotations[_subscription_annotation]
	error := {
		"message": sprintf("Value of %s annotation is missing", [_subscription_annotation]),
		"severity": "failure",
	}
}

_subscriptions_errors contains error if {
	some manifest in _csv_manifests
	subscription := manifest.metadata.annotations[_subscription_annotation]
	not json.is_valid(subscription)
	error := {
		"message": sprintf("Value of %s annotation is not valid JSON", [_subscription_annotation]),
		"severity": "failure",
	}
}

_subscriptions_errors contains error if {
	some manifest in _csv_manifests
	subscription := manifest.metadata.annotations[_subscription_annotation]
	some e in j.validate_schema(
		subscription,
		{
			"$schema": "http://json-schema.org/draft-07/schema#",
			"type": "array",
			"items": {"type": "string"},
			"uniqueItems": true,
			"minItems": 1,
		},
	)
	error := {
		"message": sprintf("Value of %s annotation is invalid: %s", [_subscription_annotation, e.message]),
		"severity": e.severity,
	}
}

_subscription_annotation := "operators.openshift.io/valid-subscription"

# Used by allowed_registries
_image_registry_allowed(image_repo, allowed_prefixes) if {
	some allowed_prefix in allowed_prefixes
	startswith(image_repo, allowed_prefix)
}

_related_images_result_name := "RELATED_IMAGES_DIGEST"

_related_images_oci_mime_type := "application/vnd.konflux-ci.attached-artifact.related-images+json"

# Helper function to get the correctly formatted image reference string
_image_ref(unmatched_image) := ref if {
	# Case 1: Prioritize digest if present
	unmatched_image.digest != ""
	ref := sprintf("%s@%s", [unmatched_image.repo, unmatched_image.digest])
}

_image_ref(unmatched_image) := ref if {
	# Case 2: If no digest, but a tag is present
	unmatched_image.digest == ""
	unmatched_image.tag != ""
	ref := sprintf("%s:%s", [unmatched_image.repo, unmatched_image.tag])
}

_image_ref(unmatched_image) := ref if {
	# Case 3: Fallback if neither digest nor tag is present (only repo)
	# This ensures that image_ref is *always* defined if repo exists
	unmatched_image.digest == ""
	unmatched_image.tag == ""
	ref := unmatched_image.repo
}
