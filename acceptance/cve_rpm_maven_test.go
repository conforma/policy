// Copyright The Conforma Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

func TestCVERPMMavenSilentPasses(t *testing.T) {
	type regression struct {
		name, policy, collection, legacy, successor string
		warning                                     bool
		baseline, mutation                          map[string]any
		ruleData, mutatedRuleData                   map[string]any
	}
	var cases []regression
	for key, legacy := range map[string]string{
		"warn_cve_security_levels":               "cve.cve_warnings",
		"restrict_cve_security_levels":           "cve.cve_blockers",
		"warn_unpatched_cve_security_levels":     "cve.unpatched_cve_warnings",
		"restrict_unpatched_cve_security_levels": "cve.unpatched_cve_blockers",
	} {
		ruleData := map[string]any{
			"warn_cve_security_levels": []string{}, "restrict_cve_security_levels": []string{},
			"warn_unpatched_cve_security_levels": []string{}, "restrict_unpatched_cve_security_levels": []string{},
		}
		ruleData[key] = []string{"critical"}
		fixed := "1.2.3"
		if strings.Contains(key, "unpatched") {
			fixed = ""
		}
		cases = append(cases, regression{
			name: "G05/" + key, policy: "cve", collection: "@minimal", legacy: legacy,
			successor: "cve.clair_vulnerability_fields", warning: strings.HasPrefix(key, "warn_"),
			baseline: ec2239ClairInput("Critical", fixed), mutation: ec2239ClairInput(1, fixed), ruleData: ruleData,
		})
		if fixed == "" {
			cases = append(cases, regression{
				name: "G06/" + key, policy: "cve", collection: "@minimal", legacy: legacy,
				successor: "cve.clair_vulnerability_fields", warning: strings.HasPrefix(key, "warn_"),
				baseline: ec2239ClairInput("Critical", ""), mutation: ec2239ClairInput("Critical", nil), ruleData: ruleData,
			})
		}
	}
	spdxInput := map[string]any{"attestations": []any{map[string]any{"statement": map[string]any{
		"predicateType": "https://spdx.dev/Document",
		"predicate":     map[string]any{"packages": []any{map[string]any{"downloadLocation": "https://unpermitted.example/a.rpm"}}},
	}}}}
	cases = append(cases,
		regression{
			name: "G07", policy: "rpm_build_deps", collection: "@redhat_security",
			legacy: "rpm_build_deps.download_location_valid", successor: "rpm_build_deps.allowed_rpm_build_dependency_sources_format_v2", warning: true,
			baseline: spdxInput, mutation: spdxInput,
			ruleData:        map[string]any{"allowed_rpm_build_dependency_sources": []string{"^https://permitted.example/"}},
			mutatedRuleData: map[string]any{"allowed_rpm_build_dependency_sources": "^https://permitted.example/"},
		},
		regression{
			name: "G08", policy: "rpm_pipeline", collection: "@redhat_rpms",
			legacy: "rpm_pipeline.invalid_pipeline", successor: "rpm_pipeline.pipeline_permitted_v2",
			baseline: ec2239TaskInput(map[string]any{
				"invocation": map[string]any{"environment": map[string]any{"labels": map[string]any{"build.appstudio.redhat.com/pipeline": "bad"}}},
			}),
			mutation: ec2239TaskInput(map[string]any{
				"invocation": map[string]any{"environment": map[string]any{"labels": map[string]any{"build.appstudio.redhat.com/pipeline": "bad"}}},
			}),
			ruleData:        map[string]any{"allowed_rpm_build_pipelines": []string{"good"}},
			mutatedRuleData: map[string]any{"allowed_rpm_build_pipelines": "good"},
		},
		regression{
			name: "G09", policy: "rpm_signature", collection: "@redhat_rpms",
			legacy: "rpm_signature.allowed", successor: "rpm_signature.result_format_v2",
			baseline: ec2239TaskInput(map[string]any{"results": []any{map[string]any{
				"name": "RPMS_DATA", "value": map[string]any{"keys": map[string]any{"abcdef0123456789": 1}},
			}}}),
			mutation: ec2239TaskInput(map[string]any{"results": []any{map[string]any{
				"name": "RPMS_DATA", "value": map[string]any{"ignored": true},
			}}}),
			ruleData: map[string]any{"allowed_rpm_signature_keys": []string{"bcdef0123456789a"}},
		},
		regression{
			name: "G26", policy: "rpm_ostree_task", collection: "@redhat",
			legacy: "rpm_ostree_task.builder_image_param", successor: "rpm_ostree_task.builder_image_param_v2",
			baseline: ec2239TaskInput(map[string]any{
				"invocation": map[string]any{"parameters": map[string]any{"BUILDER_IMAGE": "registry.local/builder:latest"}},
			}),
			mutation: ec2239TaskInput(map[string]any{"invocation": map[string]any{"parameters": map[string]any{}}}),
			ruleData: map[string]any{"allowed_rpm_ostree_builder_image_prefixes": []string{"registry.local/builder"}},
		},
		regression{
			name: "G44", policy: "maven_repos", collection: "@redhat_maven",
			legacy: "release.maven_repos.deny_unpermitted_urls", successor: "release.maven_repos.component_purl_is_string",
			baseline: ec2239MavenInput("pkg:maven/org.example/example@1"), mutation: ec2239MavenInput(nil),
			ruleData: map[string]any{"allowed_maven_repositories": []string{"https://permitted.example/"}},
		},
		regression{
			name: "G55", policy: "maven_repos", collection: "@redhat_maven", successor: "release.maven_repos.policy_data_v2",
			baseline: map[string]any{}, mutation: map[string]any{},
			ruleData:        map[string]any{"allowed_maven_repositories": []string{"https://permitted.example/"}},
			mutatedRuleData: map[string]any{"allowed_maven_repositories": []any{1}},
		},
	)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.policy == "maven_repos" {
				// The acceptance CLI v0.10.5 groups nested packages by their first segment,
				// selecting namespace "release" instead of "release.maven_repos".
				// Verify the default OPA result and collection here. End-to-end
				// Maven CLI selection remains blocked by that separate CLI defect.
				baseline := ec2239MavenResults(t, tc.baseline, tc.ruleData)
				ec2239AssertMavenCode(t, baseline, tc.legacy, tc.legacy != "")
				ec2239AssertMavenCode(t, baseline, tc.successor, false)
				mutatedData := tc.ruleData
				if tc.mutatedRuleData != nil {
					mutatedData = tc.mutatedRuleData
				}
				results := ec2239MavenResults(t, tc.mutation, mutatedData)
				ec2239AssertMavenCode(t, results, tc.successor, true)
				for _, result := range results {
					if result.Code == tc.successor && result.EffectiveOn != "2027-03-15T00:00:00Z" {
						t.Fatalf("unexpected migration date: %+v", result)
					}
				}
				return
			}
			baseline := ec2239Report(t, tc.policy, tc.collection, tc.baseline, tc.ruleData, "2027-03-16T00:00:00Z")
			if tc.legacy != "" {
				assertImageAttestationCode(t, baseline, tc.legacy, !tc.warning, tc.warning)
			} else {
				assertImageAttestationCode(t, baseline, tc.successor, false, false)
			}
			mutatedData := tc.ruleData
			if tc.mutatedRuleData != nil {
				mutatedData = tc.mutatedRuleData
			}
			before := ec2239Report(t, tc.policy, tc.collection, tc.mutation, mutatedData, "2027-03-14T00:00:00Z")
			assertImageAttestationCode(t, before, tc.successor, false, true)
			after := ec2239Report(t, tc.policy, tc.collection, tc.mutation, mutatedData, "2027-03-16T00:00:00Z")
			assertImageAttestationCode(t, after, tc.successor, true, false)
		})
	}
}

func TestEC2239MavenComponentsWithoutPURLs(t *testing.T) {
	doc := map[string]any{"attestations": []any{map[string]any{"statement": map[string]any{
		"predicateType": "https://cyclonedx.org/bom",
		"predicate": map[string]any{"components": []any{
			map[string]any{
				"type": "library", "name": "example", "purl": "pkg:maven/org.example/example@1",
				"externalRefs": []any{map[string]any{"type": "distribution", "url": "https://permitted.example/"}},
			},
			map[string]any{"type": "file", "name": "application.conf"},
		}},
	}}}}
	results := ec2239MavenResults(t, doc, map[string]any{
		"allowed_maven_repositories": []string{"https://permitted.example/"},
	})
	if len(results) != 0 {
		t.Fatalf("valid Maven and file components produced findings: %+v", results)
	}
}

func TestEC2239RPMMissingDiagnosticName(t *testing.T) {
	taskV02 := map[string]any{
		"ref": map[string]any{"name": "rpm-ostree", "kind": "Task"},
		"invocation": map[string]any{
			"parameters":  map[string]any{},
			"environment": map[string]any{"labels": map[string]any{"build.appstudio.redhat.com/pipeline": "bad"}},
		},
	}
	taskV1 := slsaV1Task("rpm-ostree", "registry.local/tasks/rpm-ostree:latest")
	labelsV1 := taskV1["metadata"].(map[string]any)["labels"].(map[string]any)
	delete(labelsV1, "tekton.dev/pipelineTask")
	labelsV1["build.appstudio.redhat.com/pipeline"] = "bad"
	statementV1 := slsaV1Statement("registry.local/image", v1.Hash{
		Algorithm: "sha256", Hex: strings.Repeat("a", 64),
	}, []map[string]any{taskV1}, false, "test-run")
	inputs := map[string]map[string]any{
		"slsa_v02": ec2239SLSAV02TaskInput(taskV02),
		"slsa_v1":  {"attestations": []any{map[string]any{"statement": statementV1}}},
	}
	checks := []struct {
		policy, collection, code string
		ruleData                 map[string]any
	}{
		{
			policy: "rpm_ostree_task", collection: "@redhat", code: "rpm_ostree_task.builder_image_param_v2",
			ruleData: map[string]any{"allowed_rpm_ostree_builder_image_prefixes": []string{"registry.local/builder"}},
		},
		{
			policy: "rpm_pipeline", collection: "@redhat_rpms", code: "rpm_pipeline.pipeline_permitted_v2",
			ruleData: map[string]any{"allowed_rpm_build_pipelines": "good"},
		},
	}
	for _, check := range checks {
		for version, doc := range inputs {
			t.Run(check.policy+"/"+version, func(t *testing.T) {
				before := ec2239Report(t, check.policy, check.collection, doc, check.ruleData, "2027-03-14T00:00:00Z")
				assertImageAttestationCode(t, before, check.code, false, true)
				after := ec2239Report(t, check.policy, check.collection, doc, check.ruleData, "2027-03-16T00:00:00Z")
				assertImageAttestationCode(t, after, check.code, true, false)
			})
		}
	}
}

func ec2239ClairInput(severity, fixed any) map[string]any {
	return map[string]any{"ec2239_clair_reports": []any{map[string]any{"vulnerabilities": map[string]any{
		"one": map[string]any{"name": "CVE-EC2239", "normalized_severity": severity, "fixed_in_version": fixed},
	}}}}
}

func ec2239TaskInput(fields map[string]any) map[string]any {
	task := map[string]any{"name": "rpm-ostree", "ref": map[string]any{"name": "rpm-ostree", "kind": "Task"}}
	for key, value := range fields {
		task[key] = value
	}
	return ec2239SLSAV02TaskInput(task)
}

func ec2239SLSAV02TaskInput(task map[string]any) map[string]any {
	return map[string]any{"attestations": []any{map[string]any{"statement": map[string]any{
		"predicateType": "https://slsa.dev/provenance/v0.2",
		"predicate":     map[string]any{"buildType": "tekton.dev/v1/PipelineRun", "buildConfig": map[string]any{"tasks": []any{task}}},
	}}}}
}

func ec2239MavenInput(purl any) map[string]any {
	return map[string]any{"attestations": []any{map[string]any{"statement": map[string]any{
		"predicateType": "https://cyclonedx.org/bom",
		"predicate": map[string]any{"components": []any{map[string]any{
			"name": "example", "purl": purl,
			"externalRefs": []any{map[string]any{"type": "distribution", "url": "https://unpermitted.example/"}},
		}}},
	}}}}
}

func ec2239Report(t *testing.T, policy, selector string, doc, ruleData map[string]any, effectiveTime string) report {
	t.Helper()
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// Only report/SBOM discovery is substituted here. Colocated Rego tests cover
	// the real Clair REPORTS/manifest/blob chain. The real CLI exercises collection
	// selection, default builtin-error behavior, and the warning-to-failure rollout.
	shims := map[string]string{
		"clair.rego": "package cve\nimport rego.v1\n_cve_scan_reports contains report if { some report in input.ec2239_clair_reports }\n",
		"sbom.rego":  "package lib.sbom\nimport rego.v1\n_verified_sbom_attestations contains att if { some att in input.attestations }\n",
	}
	for name, content := range shims {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeJSON := func(name string, value any) string {
		t.Helper()
		content, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		filename := filepath.Join(dir, name)
		if err := os.WriteFile(filename, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return filename
	}
	inputFile := writeJSON("input.json", doc)
	configFile := writeJSON("config.json", map[string]any{"sources": []any{map[string]any{
		"policy": []string{filepath.Join(root, "policy/lib"), filepath.Join(root, "policy/release/lib"), filepath.Join(root, "policy/release", policy), dir},
		"data":   []string{filepath.Join(root, "example/data")}, "ruleData": ruleData,
		"config": map[string]any{"include": []string{selector}},
	}}})
	cmd := exec.Command(ecBinary, "validate", "input", inputFile, "--policy", configFile,
		"--strict=false", "--info", "--output", "json", "--effective-time", effectiveTime, "--allow-past-effective-time")
	output, err := cmd.Output()
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			t.Fatalf("validate input: %v\n%s", err, exit.Stderr)
		}
		t.Fatal(err)
	}
	var r report
	if err := json.Unmarshal(output, &r); err != nil {
		t.Fatalf("decode report: %v\n%s", err, output)
	}
	if len(r.FilePaths) != 1 {
		t.Fatalf("expected one evaluated input, got %d", len(r.FilePaths))
	}
	return r
}

// Keep the default builtin-error handling: these regressions must produce named
// results without --strict-builtin-errors. This uses the same pinned ec binary.
type ec2239MavenResult struct {
	Code        string   `json:"code"`
	EffectiveOn string   `json:"effective_on"`
	Collections []string `json:"collections"`
}

func ec2239MavenResults(t *testing.T, doc, ruleData map[string]any) []ec2239MavenResult {
	t.Helper()
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, value := range map[string]any{"input.json": doc, "data.json": map[string]any{"rule_data": ruleData}} {
		content, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	shim := "package lib.sbom\nimport rego.v1\n_verified_sbom_attestations contains att if { some att in input.attestations }\n"
	shimFile := filepath.Join(dir, "sbom.rego")
	if err := os.WriteFile(shimFile, []byte(shim), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"opa", "eval", "--format", "raw", "--input", filepath.Join(dir, "input.json")}
	for _, path := range []string{"policy/lib", "policy/release/lib", "policy/release/maven_repos"} {
		args = append(args, "--data", filepath.Join(root, path))
	}
	args = append(args, "--data", shimFile, "--data", filepath.Join(dir, "data.json"),
		`[result | some result in data.release.maven_repos.deny; "redhat_maven" in result.collections]`)
	output, err := exec.Command(ecBinary, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("default Maven OPA evaluation: %v\n%s", err, output)
	}
	var results []ec2239MavenResult
	if err := json.Unmarshal(output, &results); err != nil {
		t.Fatalf("decode Maven OPA results: %v\n%s", err, output)
	}
	return results
}

func ec2239AssertMavenCode(t *testing.T, results []ec2239MavenResult, code string, present bool) {
	t.Helper()
	if code == "" {
		return
	}
	found := false
	for _, result := range results {
		if result.Code == code {
			found = true
			if !slices.Contains(result.Collections, "redhat_maven") {
				t.Fatalf("Maven result missing collection: %+v", result)
			}
		}
	}
	if found != present {
		t.Fatalf("Maven code %s present=%t, want %t: %+v", code, found, present, results)
	}
}
