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
	"sort"
	"strings"
	"testing"
)

func TestTranslateVendoredHubRules(t *testing.T) {
	cases, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	probed := 0
	for _, c := range cases {
		if c.Skip != "" {
			got[c.File] = c.Skip
			continue
		}
		if c.Probe == nil {
			t.Fatalf("%s has no probe and no skip", c.File)
		}
		if !c.Install {
			t.Fatalf("%s is probed but not installed", c.File)
		}
		probed++
	}
	if !sameMap(got, expectedHubSkips) {
		t.Fatalf("probed %d\n%s", probed, formatSkips(got))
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

// expectedHubSkips is the representative set. A new failure or a cured file fails the test.
var expectedHubSkips = map[string]string{
	"base-config.yaml":                 "translated SecLang does not deny",
	"crs-4.31.yaml":                    "duplicates the CRS baseline kubeWAF ships; pass --include-crs to convert it",
	"crs-exclusion-plugin-cpanel.yaml": "translated SecLang does not deny",
	"crs.yaml":                         "duplicates the CRS baseline kubeWAF ships; pass --include-crs to convert it",
	"generic-freemarker-ssti.yaml":     "SecLang does not parse",
	"vpatch-CVE-2014-5181.yaml":        "translated SecLang contains a disallowed operator or action",
	"vpatch-CVE-2026-109618.yaml":      "no request matches this rule under Coraza",
	"vpatch-git-config.yaml":           "no request matches this rule under Coraza",
}
