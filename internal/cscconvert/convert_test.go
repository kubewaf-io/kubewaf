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
	if len(got) != 2 {
		t.Fatalf("objects %d", len(got))
	}
	if got[0].Name != "crowdsecurity-example" || got[1].Name != "crowdsecurity-vpatch-example" {
		t.Fatalf("order %s %s", got[0].Name, got[1].Name)
	}
	if got[0].Namespace != "edge" || got[0].Labels["app"] != "kubewaf" {
		t.Fatalf("meta %+v", got[0].ObjectMeta)
	}
	if got[0].Spec.AllowedNamespaces.From != wafv1alpha1.NamespacesFromAll {
		t.Fatal(got[0].Spec.AllowedNamespaces)
	}
	if len(got[0].Spec.AppsecRules) != 1 || got[0].Spec.AppsecRules[0].Rules[1].And[0].Match.Value != "2" {
		t.Fatalf("inlined %#v", got[0].Spec.AppsecRules)
	}
	if got[0].Spec.AppsecRules[0].Labels.References[0] != "https://example.test/one" {
		t.Fatalf("references %+v", got[0].Spec.AppsecRules[0].Labels)
	}
	raw, err := Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Convert([]string{dir}, opt)
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := Marshal(again)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != string(raw2) {
		t.Fatal("marshal is not stable")
	}
}

func TestDNSName(t *testing.T) {
	if got := DNSName("crowdsecurity/vpatch-CVE-2017-9841"); got != "crowdsecurity-vpatch-cve-2017-9841" {
		t.Fatal(got)
	}
}
