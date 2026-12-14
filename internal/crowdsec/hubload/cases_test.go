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

package hubload

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	"github.com/kubewaf-io/kubewaf/internal/cscconvert"
)

func TestChartMatchesConverter(t *testing.T) {
	cases, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	chart := filepath.Clean(filepath.Join(rulesDir(), "..", "..", "..", "..", "..", "..", ".."))
	files := filepath.Join(chart, "charts", "kubewaf-crowdsec", "files")
	entries, err := os.ReadDir(files)
	if err != nil {
		t.Fatal(err)
	}
	out, err := cscconvert.Convert([]string{rulesDir()}, cscconvert.Options{
		AllowedNamespaces: wafv1alpha1.AllowedNamespaces{From: wafv1alpha1.NamespacesFromSame},
		DataDir:           dataDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct{}{}
	for _, col := range out.Collections {
		want[col.Name+".yaml"] = struct{}{}
	}
	for _, rule := range out.Rules {
		want[rule.Name+".yaml"] = struct{}{}
	}
	for _, action := range out.Actions {
		want[action.Name+".yaml"] = struct{}{}
	}
	for _, set := range out.RuleSets {
		want[set.Name+".yaml"] = struct{}{}
	}
	if len(entries) != len(want) {
		t.Fatalf("chart files %d converter %d; run make crowdsec-chart", len(entries), len(want))
	}
	for _, ent := range entries {
		if _, ok := want[ent.Name()]; !ok {
			t.Fatalf("chart has %s which the converter did not emit", ent.Name())
		}
	}
	skip, err := os.ReadFile(filepath.Join(chart, "charts", "kubewaf-crowdsec", "skip.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(skip) != SkipFile(cases) {
		t.Fatal("skip.txt is stale; run make crowdsec-chart")
	}
}

func TestTranslateEveryHubRule(t *testing.T) {
	cases, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) < 200 {
		t.Fatalf("rules %d", len(cases))
	}
	got := map[string]string{}
	probed := 0
	installed := 0
	for _, c := range cases {
		if c.Skip != "" {
			got[c.File] = c.Skip
		} else if c.Probe == nil {
			t.Fatalf("%s has no probe and no skip", c.File)
		} else {
			probed++
		}
		if c.Install {
			installed++
		}
		if c.Skip == "" && !c.Install {
			t.Fatalf("%s is probed but not installed", c.File)
		}
	}
	if !sameMap(got, expectedHubSkips) {
		t.Fatalf("probed %d installed %d\n%s", probed, installed, formatSkips(got))
	}
	if probed == 0 {
		t.Fatal("no probes")
	}
}

func formatSkips(got map[string]string) string {
	files := make([]string, 0, len(got))
	for file := range got {
		files = append(files, file)
	}
	sort.Strings(files)
	var b strings.Builder
	for _, file := range files {
		fmt.Fprintf(&b, "%q: %q,\n", file, got[file])
	}
	return b.String()
}

func sameMap(got, want map[string]string) bool {
	if len(got) != len(want) {
		return false
	}
	for k, v := range got {
		if want[k] != v {
			return false
		}
	}
	return true
}

// expectedHubSkips is the explicit list. A new failure or a cured file fails the test.
var expectedHubSkips = map[string]string{
	"base-config.yaml":                        "translated SecLang does not deny",
	"crs-4.31.yaml":                           "duplicates the CRS baseline kubeWAF ships; pass --include-crs to convert it",
	"crs-exclusion-plugin-cpanel.yaml":        "translated SecLang does not deny",
	"crs-exclusion-plugin-dokuwiki.yaml":      "translated SecLang does not deny",
	"crs-exclusion-plugin-drupal.yaml":        "translated SecLang does not deny",
	"crs-exclusion-plugin-google-oauth2.yaml": "translated SecLang does not deny",
	"crs-exclusion-plugin-nextcloud.yaml":     "translated SecLang does not deny",
	"crs-exclusion-plugin-phpbb.yaml":         "translated SecLang does not deny",
	"crs-exclusion-plugin-phpmyadmin.yaml":    "translated SecLang does not deny",
	"crs-exclusion-plugin-wordpress.yaml":     "translated SecLang does not deny",
	"crs-exclusion-plugin-xenforo.yaml":       "translated SecLang does not deny",
	"crs.yaml":                                "duplicates the CRS baseline kubeWAF ships; pass --include-crs to convert it",
	"generic-freemarker-ssti.yaml":            "SecLang does not parse",
	"vpatch-CVE-2014-5181.yaml":               "translated SecLang contains a disallowed operator or action",
	"vpatch-CVE-2018-1000861.yaml":            "no request matches this rule under Coraza",
	"vpatch-CVE-2019-12989.yaml":              "no request matches this rule under Coraza",
	"vpatch-CVE-2020-25078.yaml":              "no request matches this rule under Coraza",
	"vpatch-CVE-2021-3129.yaml":               "no request matches this rule under Coraza",
	"vpatch-CVE-2022-22965.yaml":              "SecLang does not parse",
	"vpatch-CVE-2022-25488.yaml":              "no request matches this rule under Coraza",
	"vpatch-CVE-2022-27926.yaml":              "no request matches this rule under Coraza",
	"vpatch-CVE-2022-38627.yaml":              "no request matches this rule under Coraza",
	"vpatch-CVE-2023-22527.yaml":              "SecLang does not parse",
	"vpatch-CVE-2023-23063.yaml":              "no request matches this rule under Coraza",
	"vpatch-CVE-2023-23752.yaml":              "no request matches this rule under Coraza",
	"vpatch-CVE-2023-24489.yaml":              "SecLang does not parse",
	"vpatch-CVE-2023-4634.yaml":               "no request matches this rule under Coraza",
	"vpatch-CVE-2023-6360.yaml":               "no request matches this rule under Coraza",
	"vpatch-CVE-2023-6623.yaml":               "no request matches this rule under Coraza",
	"vpatch-CVE-2024-1061.yaml":               "no request matches this rule under Coraza",
	"vpatch-CVE-2024-23897.yaml":              "SecLang does not parse",
	"vpatch-CVE-2024-27564.yaml":              "no request matches this rule under Coraza",
	"vpatch-CVE-2024-29824.yaml":              "SecLang does not parse",
	"vpatch-CVE-2024-32870.yaml":              "translated SecLang contains a disallowed operator or action",
	"vpatch-CVE-2024-51378.yaml":              "no request matches this rule under Coraza",
	"vpatch-CVE-2024-51567.yaml":              "no request matches this rule under Coraza",
	"vpatch-CVE-2025-11201.yaml":              "SecLang does not parse",
	"vpatch-CVE-2025-11700.yaml":              "SecLang does not parse",
	"vpatch-CVE-2025-24582.yaml":              "no request matches this rule under Coraza",
	"vpatch-CVE-2025-31324.yaml":              "no request matches this rule under Coraza",
	"vpatch-CVE-2025-3248.yaml":               "translated SecLang contains a disallowed operator or action",
	"vpatch-CVE-2025-36604.yaml":              "no request matches this rule under Coraza",
	"vpatch-CVE-2025-37164.yaml":              "no request matches this rule under Coraza",
	"vpatch-CVE-2025-55748.yaml":              "no request matches this rule under Coraza",
	"vpatch-CVE-2025-57819.yaml":              "no request matches this rule under Coraza",
	"vpatch-CVE-2025-9316.yaml":               "SecLang does not parse",
	"vpatch-CVE-2026-0768.yaml":               "translated SecLang contains a disallowed operator or action",
	"vpatch-CVE-2026-109619.yaml":             "SecLang does not parse",
	"vpatch-CVE-2026-114938.yaml":             "translated SecLang contains a disallowed operator or action",
	"vpatch-CVE-2026-1207.yaml":               "no request matches this rule under Coraza",
	"vpatch-CVE-2026-132825.yaml":             "no request matches this rule under Coraza",
	"vpatch-CVE-2026-23744.yaml":              "no request matches this rule under Coraza",
	"vpatch-CVE-2026-34910.yaml":              "translated SecLang contains a disallowed operator or action",
	"vpatch-CVE-2026-48356.yaml":              "no request matches this rule under Coraza",
	"vpatch-CVE-2026-63030.yaml":              "SecLang does not parse",
	"vpatch-CVE-2026-72898.yaml":              "SecLang does not parse",
	"vpatch-CVE-2026-97229.yaml":              "no request matches this rule under Coraza",
	"vpatch-git-config.yaml":                  "no request matches this rule under Coraza",
}
