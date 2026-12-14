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
	"reflect"
	"strings"
	"testing"

	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
)

func TestRuleMeta(t *testing.T) {
	flowise := flowiseLabels()
	tests := []struct {
		name        string
		rules       []wafv1alpha1.AppSecRule
		labels      map[string]string
		annotations map[string]string
	}{
		{
			name:  "flowise rule",
			rules: []wafv1alpha1.AppSecRule{{Name: "crowdsecurity/vpatch-CVE-2025-59528", Labels: flowise}},
			labels: map[string]string{
				"crowdsec.kubewaf.io/attack":         "T1190",
				"crowdsec.kubewaf.io/attack-t1190":   "true",
				"crowdsec.kubewaf.io/behavior":       "http_exploit",
				"crowdsec.kubewaf.io/confidence":     "3",
				"crowdsec.kubewaf.io/cve":            "CVE-2025-59528",
				"crowdsec.kubewaf.io/cve-2025-59528": "true",
				"crowdsec.kubewaf.io/cwe":            "CWE-94",
				"crowdsec.kubewaf.io/cwe-94":         "true",
				"crowdsec.kubewaf.io/service":        "http",
				"crowdsec.kubewaf.io/spoofable":      "0",
				"crowdsec.kubewaf.io/type":           "exploit",
			},
			annotations: map[string]string{
				"crowdsec.kubewaf.io/label": "Flowise - RCE",
			},
		},
		{
			name: "rules that agree",
			rules: []wafv1alpha1.AppSecRule{
				{Labels: flowise},
				{Labels: flowiseLabels()},
			},
			labels: map[string]string{
				"crowdsec.kubewaf.io/attack":         "T1190",
				"crowdsec.kubewaf.io/attack-t1190":   "true",
				"crowdsec.kubewaf.io/behavior":       "http_exploit",
				"crowdsec.kubewaf.io/confidence":     "3",
				"crowdsec.kubewaf.io/cve":            "CVE-2025-59528",
				"crowdsec.kubewaf.io/cve-2025-59528": "true",
				"crowdsec.kubewaf.io/cwe":            "CWE-94",
				"crowdsec.kubewaf.io/cwe-94":         "true",
				"crowdsec.kubewaf.io/service":        "http",
				"crowdsec.kubewaf.io/spoofable":      "0",
				"crowdsec.kubewaf.io/type":           "exploit",
			},
			annotations: map[string]string{
				"crowdsec.kubewaf.io/label": "Flowise - RCE",
			},
		},
		{
			name: "conflicting keys are omitted",
			rules: []wafv1alpha1.AppSecRule{
				{Labels: &wafv1alpha1.AppSecLabels{
					Type: "exploit", Service: "http", Behavior: "http:exploit",
					Label: "One", Classification: []string{"cve.CVE-1", "attack.T1190"},
				}},
				{Labels: &wafv1alpha1.AppSecLabels{
					Type: "exploit", Service: "http", Behavior: "http:scan",
					Label: "Two", Classification: []string{"cve.CVE-2", "attack.T1190"},
				}},
			},
			labels: map[string]string{
				"crowdsec.kubewaf.io/attack":       "T1190",
				"crowdsec.kubewaf.io/attack-t1190": "true",
				"crowdsec.kubewaf.io/service":      "http",
				"crowdsec.kubewaf.io/type":         "exploit",
			},
			annotations: map[string]string{
				"crowdsec.kubewaf.io/classification": "attack.T1190,cve.CVE-1,cve.CVE-2",
			},
		},
		{
			name: "missing key is not agreement",
			rules: []wafv1alpha1.AppSecRule{
				{Labels: &wafv1alpha1.AppSecLabels{Type: "exploit", Service: "http"}},
				{Labels: &wafv1alpha1.AppSecLabels{Type: "exploit"}},
			},
			labels: map[string]string{
				"crowdsec.kubewaf.io/type": "exploit",
			},
		},
		{
			name: "unlabeled rule blocks derived keys",
			rules: []wafv1alpha1.AppSecRule{
				{Labels: flowise},
				{},
			},
			annotations: map[string]string{
				"crowdsec.kubewaf.io/classification": "attack.T1190,cve.CVE-2025-59528,cwe.CWE-94",
			},
		},
		{
			name: "multi valued classification stays out of labels",
			rules: []wafv1alpha1.AppSecRule{{Labels: &wafv1alpha1.AppSecLabels{
				Type:           "exploit",
				Service:        "http",
				Classification: []string{"cve.CVE-2024-0012", "attack.T1595", "attack.T1190", "cwe.CWE-306"},
			}}},
			labels: map[string]string{
				"crowdsec.kubewaf.io/attack-t1190":  "true",
				"crowdsec.kubewaf.io/attack-t1595":  "true",
				"crowdsec.kubewaf.io/cve":           "CVE-2024-0012",
				"crowdsec.kubewaf.io/cve-2024-0012": "true",
				"crowdsec.kubewaf.io/cwe":           "CWE-306",
				"crowdsec.kubewaf.io/cwe-306":       "true",
				"crowdsec.kubewaf.io/service":       "http",
				"crowdsec.kubewaf.io/type":          "exploit",
			},
			annotations: map[string]string{
				"crowdsec.kubewaf.io/classification": "attack.T1190,attack.T1595,cve.CVE-2024-0012,cwe.CWE-306",
			},
		},
		{
			name: "unknown classification prefix is skipped",
			rules: []wafv1alpha1.AppSecRule{{Labels: &wafv1alpha1.AppSecLabels{
				Type:           "exploit",
				Classification: []string{"cve.CVE-1", "capec.CAPEC-100"},
			}}},
			labels: map[string]string{
				"crowdsec.kubewaf.io/cve":   "CVE-1",
				"crowdsec.kubewaf.io/cve-1": "true",
				"crowdsec.kubewaf.io/type":  "exploit",
			},
			annotations: map[string]string{
				"crowdsec.kubewaf.io/classification": "capec.CAPEC-100,cve.CVE-1",
			},
		},
		{
			name: "unsanitizable value is dropped",
			rules: []wafv1alpha1.AppSecRule{{Labels: &wafv1alpha1.AppSecLabels{
				Type:     "exploit",
				Behavior: ":::",
				Service:  "http",
			}}},
			labels: map[string]string{
				"crowdsec.kubewaf.io/service": "http",
				"crowdsec.kubewaf.io/type":    "exploit",
			},
		},
		{
			name: "malformed CWE.22 is CWE-22",
			rules: []wafv1alpha1.AppSecRule{{Labels: &wafv1alpha1.AppSecLabels{
				Classification: []string{"CWE.22", "cve.CVE-2024-4577"},
			}}},
			labels: map[string]string{
				"crowdsec.kubewaf.io/cve":           "CVE-2024-4577",
				"crowdsec.kubewaf.io/cve-2024-4577": "true",
				"crowdsec.kubewaf.io/cwe":           "CWE-22",
				"crowdsec.kubewaf.io/cwe-22":        "true",
			},
		},
		{
			name: "presence label is omitted when rules disagree",
			rules: []wafv1alpha1.AppSecRule{
				{Labels: &wafv1alpha1.AppSecLabels{Classification: []string{"cwe.CWE-22", "cwe.CWE-94"}}},
				{Labels: &wafv1alpha1.AppSecLabels{Classification: []string{"cwe.CWE-22"}}},
			},
			labels: map[string]string{
				"crowdsec.kubewaf.io/cwe-22": "true",
			},
			annotations: map[string]string{
				"crowdsec.kubewaf.io/classification": "cwe.CWE-22,cwe.CWE-94",
			},
		},
		{
			name: "references are not metadata",
			rules: []wafv1alpha1.AppSecRule{{Labels: &wafv1alpha1.AppSecLabels{
				Service:    "http",
				References: []string{"https://example.test/one"},
			}}},
			labels: map[string]string{
				"crowdsec.kubewaf.io/service": "http",
			},
		},
		{
			name:  "no rules",
			rules: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			labels, annotations := ruleMeta(tt.rules)
			if !reflect.DeepEqual(labels, tt.labels) {
				t.Fatalf("labels\ngot  %#v\nwant %#v", labels, tt.labels)
			}
			if !reflect.DeepEqual(annotations, tt.annotations) {
				t.Fatalf("annotations\ngot  %#v\nwant %#v", annotations, tt.annotations)
			}
		})
	}
}

func TestSanitizeLabelValue(t *testing.T) {
	long := strings.Repeat("a", 64)
	tests := []struct {
		in   string
		want string
		ok   bool
	}{
		{in: "http:exploit", want: "http_exploit", ok: true},
		{in: "exploit", want: "exploit", ok: true},
		{in: "CVE-2025-59528", want: "CVE-2025-59528", ok: true},
		{in: "...http...", want: "http", ok: true},
		{in: "http exploit", want: "http_exploit", ok: true},
		{in: ":::", ok: false},
		{in: "", ok: false},
		{in: long, want: strings.Repeat("a", 63), ok: true},
		{in: strings.Repeat("b", 62) + "___tail", want: strings.Repeat("b", 62), ok: true},
		{in: "a" + strings.Repeat("!", 80), want: "a", ok: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, ok := sanitizeLabelValue(tt.in)
			if ok != tt.ok || got != tt.want {
				t.Fatalf("sanitize(%q) = %q %v, want %q %v", tt.in, got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestExplicitLabelOverridesDerived(t *testing.T) {
	dir := t.TempDir()
	body := `
name: crowdsecurity/vpatch-CVE-2025-59528
rules:
  - zones: [URI]
    match:
      type: contains
      value: /admin
labels:
  type: exploit
  service: http
  behavior: "http:exploit"
  label: Flowise - RCE
  classification:
    - cve.CVE-2025-59528
    - attack.T1190
    - cwe.CWE-94
`
	path := filepath.Join(dir, "rule.yaml")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := Convert([]string{path}, Options{Labels: map[string]string{
		"app":                          "kubewaf",
		"crowdsec.kubewaf.io/type":     "forced",
		"crowdsec.kubewaf.io/behavior": "kept",
		"crowdsec.kubewaf.io/cwe-94":   "kept",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Collections) != 1 {
		t.Fatalf("collections %d", len(got.Collections))
	}
	labels := got.Collections[0].Labels
	want := map[string]string{
		"app":                                "kubewaf",
		"crowdsec.kubewaf.io/attack":         "T1190",
		"crowdsec.kubewaf.io/attack-t1190":   "true",
		"crowdsec.kubewaf.io/behavior":       "kept",
		"crowdsec.kubewaf.io/cve":            "CVE-2025-59528",
		"crowdsec.kubewaf.io/cve-2025-59528": "true",
		"crowdsec.kubewaf.io/cwe":            "CWE-94",
		"crowdsec.kubewaf.io/cwe-94":         "kept",
		"crowdsec.kubewaf.io/service":        "http",
		"crowdsec.kubewaf.io/type":           "forced",
	}
	if !reflect.DeepEqual(labels, want) {
		t.Fatalf("labels %#v", labels)
	}
	if got.Collections[0].Annotations["crowdsec.kubewaf.io/label"] != "Flowise - RCE" {
		t.Fatalf("annotations %#v", got.Collections[0].Annotations)
	}
}

func TestCollectionKeepsSharedLabels(t *testing.T) {
	dir := t.TempDir()
	body := `
name: crowdsecurity/bundle
appsec-rules:
  - name: crowdsecurity/one
    rules:
      - zones: [URI]
        match:
          type: contains
          value: /one
    labels:
      type: exploit
      service: http
      confidence: 3
      spoofable: 0
      behavior: "http:exploit"
      classification:
        - cve.CVE-1
        - attack.T1190
        - attack.T1595
  - name: crowdsecurity/two
    rules:
      - zones: [URI]
        match:
          type: contains
          value: /two
    labels:
      type: exploit
      service: dns
      confidence: 3
      spoofable: 0
      behavior: "http:exploit"
      classification:
        - cve.CVE-2
        - attack.T1190
`
	path := filepath.Join(dir, "bundle.yaml")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := Convert([]string{path}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Collections) != 1 {
		t.Fatalf("collections %d", len(got.Collections))
	}
	col := got.Collections[0]
	want := map[string]string{
		"crowdsec.kubewaf.io/attack-t1190": "true",
		"crowdsec.kubewaf.io/behavior":     "http_exploit",
		"crowdsec.kubewaf.io/confidence":   "3",
		"crowdsec.kubewaf.io/spoofable":    "0",
		"crowdsec.kubewaf.io/type":         "exploit",
	}
	if !reflect.DeepEqual(col.Labels, want) {
		t.Fatalf("labels %#v", col.Labels)
	}
	const wantClass = "attack.T1190,attack.T1595,cve.CVE-1,cve.CVE-2"
	if col.Annotations["crowdsec.kubewaf.io/classification"] != wantClass {
		t.Fatalf("annotations %#v", col.Annotations)
	}
	raw, err := got.MarshalAll()
	if err != nil {
		t.Fatal(err)
	}
	again, err := Convert([]string{path}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := again.MarshalAll()
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != string(raw2) {
		t.Fatal("marshal is not stable")
	}
}

func TestVPatchCVE202559528Golden(t *testing.T) {
	got, err := Convert([]string{"testdata/vpatch-CVE-2025-59528.yaml"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := got.MarshalAll()
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/vpatch-CVE-2025-59528.golden.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != string(want) {
		t.Fatalf("golden mismatch\n%s", raw)
	}
}

func TestVPatchCVE20244577Metadata(t *testing.T) {
	got, err := Convert([]string{"testdata/vpatch-CVE-2024-4577.yaml"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Collections) != 1 {
		t.Fatalf("collections %d", len(got.Collections))
	}
	col := got.Collections[0]
	if col.Name != "crowdsecurity-vpatch-cve-2024-4577" {
		t.Fatal(col.Name)
	}
	want := map[string]string{
		"crowdsec.kubewaf.io/attack-t1059":  "true",
		"crowdsec.kubewaf.io/attack-t1190":  "true",
		"crowdsec.kubewaf.io/attack-t1595":  "true",
		"crowdsec.kubewaf.io/behavior":      "http_exploit",
		"crowdsec.kubewaf.io/confidence":    "3",
		"crowdsec.kubewaf.io/cve":           "CVE-2024-4577",
		"crowdsec.kubewaf.io/cve-2024-4577": "true",
		"crowdsec.kubewaf.io/cwe-707":       "true",
		"crowdsec.kubewaf.io/cwe-74":        "true",
		"crowdsec.kubewaf.io/cwe-88":        "true",
		"crowdsec.kubewaf.io/service":       "http",
		"crowdsec.kubewaf.io/spoofable":     "0",
		"crowdsec.kubewaf.io/type":          "exploit",
	}
	if !reflect.DeepEqual(col.Labels, want) {
		t.Fatalf("labels %#v", col.Labels)
	}
	if _, ok := col.Labels["crowdsec.kubewaf.io/attack"]; ok {
		t.Fatal("multi-valued attack kept a single label")
	}
	if _, ok := col.Labels["crowdsec.kubewaf.io/cwe"]; ok {
		t.Fatal("multi-valued cwe kept a single label")
	}
	if col.Annotations["crowdsec.kubewaf.io/label"] != "PHP CGI - Command Injection" {
		t.Fatal(col.Annotations)
	}
	const wantClass = "attack.T1059,attack.T1190,attack.T1595,cve.CVE-2024-4577,cwe.CWE-707,cwe.CWE-74,cwe.CWE-88"
	if col.Annotations["crowdsec.kubewaf.io/classification"] != wantClass {
		t.Fatal(col.Annotations["crowdsec.kubewaf.io/classification"])
	}
}

func flowiseLabels() *wafv1alpha1.AppSecLabels {
	return &wafv1alpha1.AppSecLabels{
		Type:           "exploit",
		Service:        "http",
		Confidence:     i32(3),
		Spoofable:      i32(0),
		Behavior:       "http:exploit",
		Label:          "Flowise - RCE",
		Classification: []string{"cve.CVE-2025-59528", "attack.T1190", "cwe.CWE-94"},
	}
}

func i32(v int32) *int32 { return &v }
