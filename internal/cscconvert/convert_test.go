/*
Copyright 2025 Buzz-IT GmbH.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package cscconvert

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
)

func TestConvertRuleAndCollection(t *testing.T) {
	dir := t.TempDir()
	rule := `
name: crowdsecurity/vpatch-example
description: example
rules:
  - zones: [URI]
    match:
      type: endsWith
      value: /admin
  - and:
      - zones: [ARGS]
        match:
          type: gte
          value: 2
labels:
  type: exploit
  service: http
  confidence: 3
  spoofable: 0
  references: https://example.test/one
`
	col := `
name: crowdsecurity/example
description: a collection
author: crowdsecurity
tags: [waf]
parsers: [crowdsecurity/appsec-logs]
appsec-rules:
  - crowdsecurity/vpatch-example
labels:
  label: Example
`
	if err := os.WriteFile(filepath.Join(dir, "b-rule.yaml"), []byte(rule), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a-collection.yaml"), []byte(col), 0o644); err != nil {
		t.Fatal(err)
	}
	opt := Options{
		Namespace:         "edge",
		Labels:            map[string]string{"app": "kubewaf"},
		AllowedNamespaces: wafv1alpha1.AllowedNamespaces{From: wafv1alpha1.NamespacesFromAll},
	}
	got, err := Convert([]string{dir}, opt)
	if err != nil {
		t.Fatal(err)
	}
	cols := got.Collections
	if len(cols) != 2 {
		t.Fatalf("objects %d", len(cols))
	}
	if cols[0].Name != "crowdsecurity-example" || cols[1].Name != "crowdsecurity-vpatch-example" {
		t.Fatalf("order %s %s", cols[0].Name, cols[1].Name)
	}
	if cols[0].Namespace != "edge" || cols[0].Labels["app"] != "kubewaf" {
		t.Fatalf("meta %+v", cols[0].ObjectMeta)
	}
	if cols[0].Labels["crowdsec.kubewaf.io/service"] != "http" || cols[0].Labels["crowdsec.kubewaf.io/confidence"] != "3" {
		t.Fatalf("derived labels %+v", cols[0].Labels)
	}
	if cols[1].Labels["crowdsec.kubewaf.io/type"] != "exploit" || cols[1].Labels["crowdsec.kubewaf.io/spoofable"] != "0" {
		t.Fatalf("rule labels %+v", cols[1].Labels)
	}
	if cols[1].Annotations != nil {
		t.Fatalf("annotations %+v", cols[1].Annotations)
	}
	if cols[0].Spec.AllowedNamespaces.From != wafv1alpha1.NamespacesFromAll {
		t.Fatal(cols[0].Spec.AllowedNamespaces)
	}
	if len(cols[0].Spec.AppsecRules) != 1 || cols[0].Spec.AppsecRules[0].Rules[1].And[0].Match.Value != "2" {
		t.Fatalf("inlined %#v", cols[0].Spec.AppsecRules)
	}
	if cols[0].Spec.AppsecRules[0].Labels.References[0] != "https://example.test/one" {
		t.Fatalf("references %+v", cols[0].Spec.AppsecRules[0].Labels)
	}
	raw, err := Marshal(cols)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Convert([]string{dir}, opt)
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := Marshal(again.Collections)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != string(raw2) {
		t.Fatal("marshal is not stable")
	}
}

func TestResolveModSecAndSkipCRS(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	if err := os.MkdirAll(data, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "words.data"), []byte("drop\nsqlmap\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "block.conf"), []byte(`
SecRule ARGS "@pmFromFile words.data" "id:1001,phase:2,deny,status:403,msg:'list'"
SecRule ARGS "@rx setenv" "id:1002,phase:2,deny"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	rule := `
name: local/files
data:
  - dest_file: words.data
    type: string
  - dest_file: block.conf
    source_url: https://example.invalid/block.conf
    type: modsec
`
	if err := os.WriteFile(filepath.Join(dir, "files.yaml"), []byte(rule), 0o644); err != nil {
		t.Fatal(err)
	}
	crs := `
name: crowdsecurity/crs
seclang_files_rules:
  - crs-setup.conf
data:
  - dest_file: crs-setup.conf
    source_url: https://example.invalid/crs-setup.conf
    type: modsec
`
	if err := os.WriteFile(filepath.Join(dir, "crs.yaml"), []byte(crs), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := Convert([]string{filepath.Join(dir, "files.yaml"), filepath.Join(dir, "crs.yaml")}, Options{DataDir: data})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Collections) != 0 {
		t.Fatalf("collections %#v", got.Collections)
	}
	if len(got.Rules) != 1 || got.Rules[0].Spec.Chain[0].Operator.Name != "pm" {
		t.Fatalf("rules %#v warnings %#v", got.Rules, got.Warnings)
	}
	var sawDisallowed bool
	for _, warning := range got.Warnings {
		if strings.Contains(warning, "disallowed") {
			sawDisallowed = true
		}
	}
	if !sawDisallowed {
		t.Fatalf("warnings %#v", got.Warnings)
	}
	if got.Rules[0].Spec.Chain[0].Operator.Value != "drop sqlmap" {
		t.Fatal(got.Rules[0].Spec.Chain[0].Operator.Value)
	}
	if len(got.RuleSets) != 1 || len(got.RuleSets[0].Spec.RuleRefs) != 1 {
		t.Fatalf("ruleset %#v", got.RuleSets)
	}
	var skipped bool
	for _, src := range got.Sources {
		if src.Name == "crowdsecurity/crs" && src.Skip != "" {
			skipped = true
		}
	}
	if !skipped {
		t.Fatalf("sources %#v", got.Sources)
	}
}

func TestDNSName(t *testing.T) {
	if got := DNSName("crowdsecurity/vpatch-CVE-2017-9841"); got != "crowdsecurity-vpatch-cve-2017-9841" {
		t.Fatal(got)
	}
}
