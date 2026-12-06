#!/usr/bin/env bash
#
# Copyright The Conforma Contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

# Compare policy-rule annotations in the current tree with those at a base
# commit and fail when a newly added deny/warn rule has insufficient
# effective_on lead time.
set -euo pipefail

# 11 weeks since we currently require 8 weeks when we're preparing a release
LEAD_DAYS="${LEAD_DAYS:-77}"
NOW_NS="${NOW_NS:-$(date -u +%s%N)}"
NEW_POLICY_LEAD_TIME_DEBUG="${NEW_POLICY_LEAD_TIME_DEBUG:-0}"

if [[ -n "${OPA:-}" ]]; then
	read -r -a opa_command <<<"${OPA}"
else
	opa_command=(go run github.com/conforma/cli opa)
fi

if ! [[ "${LEAD_DAYS}" =~ ^[1-9][0-9]*$ ]]; then
	echo "ERROR: LEAD_DAYS must be a positive integer" >&2
	exit 2
fi

if ! [[ "${NOW_NS}" =~ ^[1-9][0-9]*$ ]]; then
	echo "ERROR: NOW_NS must be a positive integer" >&2
	exit 2
fi

repo_root="$(git rev-parse --show-toplevel)"
cd "${repo_root}"

if [[ -n "${BASE_SHA:-}" ]]; then
	base_sha="${BASE_SHA}"
	base_source="BASE_SHA"
else
	if git rev-parse --verify --quiet refs/remotes/upstream/main >/dev/null; then
		base_ref="upstream/main"
	elif git rev-parse --verify --quiet refs/remotes/origin/main >/dev/null; then
		base_ref="origin/main"
	else
		echo "ERROR: BASE_SHA is not set and neither upstream/main nor origin/main exists" >&2
		exit 2
	fi
	base_sha="$(git merge-base "${base_ref}" HEAD)"
	base_source="merge-base with ${base_ref}"
fi

if ! git cat-file -e "${base_sha}^{commit}" 2>/dev/null; then
	echo "ERROR: base commit not found: ${base_sha}" >&2
	exit 2
fi

temp_dir="$(mktemp -d)"
if [[ "${NEW_POLICY_LEAD_TIME_DEBUG}" == "0" ]]; then
	trap 'rm -rf "${temp_dir}"' EXIT
fi
before_dir="${temp_dir}/before"
mkdir -p "${before_dir}"

git archive "${base_sha}" policy | tar -x -C "${before_dir}"

"${opa_command[@]}" inspect "${before_dir}" --annotations --format json |
	jq --arg prefix "${before_dir}/" '
		.namespaces |= with_entries(.value |= map(sub("^" + $prefix; "")))
		| .annotations |= map(.location.file |= sub("^" + $prefix; ""))
	' >"${temp_dir}/before.json"

"${opa_command[@]}" inspect ./policy --annotations --format json >"${temp_dir}/current.json"

jq -n \
	--slurpfile before "${temp_dir}/before.json" \
	--slurpfile current "${temp_dir}/current.json" \
	--argjson now_ns "${NOW_NS}" \
	--argjson lead_days "${LEAD_DAYS}" \
	'{
		before: $before[0],
		current: $current[0],
		now_ns: $now_ns,
		lead_days: $lead_days,
	}' >"${temp_dir}/input.json"

if [[ "${NEW_POLICY_LEAD_TIME_DEBUG}" == "1" ]]; then
	{
		echo "NEW POLICY LEAD TIME DEBUG"
		echo "debug directory: ${temp_dir}"
		echo "input: ${temp_dir}/input.json"
		echo "HEAD: $(git rev-parse HEAD)"
		echo "BASE_SHA: ${base_sha}"
		echo "BASE_SOURCE: ${base_source}"
		echo "LEAD_DAYS: ${LEAD_DAYS}"
		echo "NOW_NS: ${NOW_NS}"
		jq -r '
			"before:",
			"  annotations: \((.before.annotations // []) | length)",
			"  rule annotations: \([.before.annotations[]? | select(.annotations.scope == "rule")] | length)",
			"current:",
			"  annotations: \((.current.annotations // []) | length)",
			"  rule annotations: \([.current.annotations[]? | select(.annotations.scope == "rule")] | length)"
		' "${temp_dir}/input.json"
		"${opa_command[@]}" eval \
			--data checks/annotations.rego \
			--data checks/new_rule_lead_time.rego \
			--input "${temp_dir}/input.json" \
			--format json \
			'[rule.key | some rule in data.checks._new_rules(input.before, input.current)]' |
			jq -r '
				.result[0].expressions[0].value // [] |
				sort |
				"new eligible rules: \(length)",
				(.[] | "  \(.)")
			'
	} >&2
fi

violations="$(
	"${opa_command[@]}" eval \
		--data checks/annotations.rego \
		--data checks/new_rule_lead_time.rego \
		--input "${temp_dir}/input.json" \
		--format json \
		'data.checks.new_rule_lead_time_violation' |
		jq -r '.result[0].expressions[0].value // [] | .[]'
)"

if [[ -n "${violations}" ]]; then
	echo "${violations}"
	exit 1
fi

echo "OK: new policy rules have at least ${LEAD_DAYS} days of effective_on lead time"
