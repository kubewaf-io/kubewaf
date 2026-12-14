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
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	"github.com/kubewaf-io/kubewaf/internal/compile"
	"github.com/kubewaf-io/kubewaf/internal/crowdsec"
	"github.com/kubewaf-io/kubewaf/internal/cscconvert"
)

// HubCommit is the crowdsecurity/hub commit these rules were copied from.
const HubCommit = "f94a27a76ee230cadce04a294a6f048fa0910b54"

const (
	skipFiles      = "seclang_files_rules names files this operator does not load"
	skipData       = "data files only, no SecLang to match"
	skipNoDeny     = "translated SecLang does not deny"
	skipPlain      = "matches a plain GET /"
	skipNoProbe    = "no request matches this rule under Coraza"
	skipDuplicate  = "duplicate SecLang id"
	skipParse      = "SecLang does not parse"
	skipDisallowed = "translated SecLang contains a disallowed operator or action"
	skipReserved   = "generated rule id is reserved"
)

// Case is one vendored appsec-rules file.
type Case struct {
	File       string
	Collection wafv1alpha1.CrowdSecCollection
	Text       string
	IDs        []uint32
	// Skip is set when this file is not sent a matching request.
	Skip string
	// Install is false when the object must not be applied.
	Install bool
	Probe   *Probe
}

// Load classifies every vendored hub appsec rule.
func Load() ([]Case, error) {
	cols, err := cscconvert.Convert([]string{rulesDir()}, cscconvert.Options{
		AllowedNamespaces: wafv1alpha1.AllowedNamespaces{From: wafv1alpha1.NamespacesFromSame},
	})
	if err != nil {
		return nil, err
	}
	tests, err := indexTests()
	if err != nil {
		return nil, err
	}
	var cases []Case
	for _, col := range cols {
		if len(col.Spec.AppsecRules) != 1 {
			return nil, fmt.Errorf("%s: expected one appsec rule", col.Name)
		}
		file := fileFor(col.Spec.AppsecRules[0].Name)
		c := Case{File: file, Collection: col, Install: true}
		text, ids, reason := translate(col.Spec)
		c.Text, c.IDs = text, ids
		if reason != "" {
			c.Skip = reason
			c.Install = false
			cases = append(cases, c)
			continue
		}
		if strings.TrimSpace(text) == "" {
			c.Skip = skipData
			cases = append(cases, c)
			continue
		}
		if !denies(text) {
			c.Skip = skipNoDeny
			cases = append(cases, c)
			continue
		}
		if matches(text, plainGet()) {
			c.Skip = skipPlain
			c.Install = false
			cases = append(cases, c)
			continue
		}
		c.Probe = firstProbe(text, col.Spec.AppsecRules[0], tests[file])
		if c.Probe == nil {
			c.Skip = skipNoProbe
		}
		cases = append(cases, c)
	}
	seen := map[uint32]string{}
	for i := range cases {
		if !cases[i].Install {
			continue
		}
		var dup string
		for _, id := range cases[i].IDs {
			if prev, ok := seen[id]; ok {
				dup = prev
				break
			}
		}
		if dup != "" {
			cases[i].Skip = skipDuplicate + " with " + dup
			cases[i].Install = false
			cases[i].Probe = nil
			continue
		}
		for _, id := range cases[i].IDs {
			seen[id] = cases[i].File
		}
	}
	sort.Slice(cases, func(i, j int) bool { return cases[i].File < cases[j].File })
	return cases, nil
}

func rulesDir() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return ""
	}
	return filepath.Join(filepath.Dir(file), "testdata", "hub", "appsec-rules", "crowdsecurity")
}

func testsDir() string {
	return filepath.Join(filepath.Dir(rulesDir()), "..", "appsec-tests")
}

func translate(spec wafv1alpha1.CrowdSecCollectionSpec) (string, []uint32, string) {
	text, ids, err := crowdsec.Translate(spec)
	if err != nil {
		return "", nil, skipReason(err)
	}
	if strings.TrimSpace(text) == "" {
		return "", nil, ""
	}
	if err := compile.Parse(text); err != nil {
		return text, ids, skipParse
	}
	if err := compile.CheckBundle(compile.Bundle{After: text}); err != nil {
		if strings.Contains(err.Error(), "disallowed") {
			return text, ids, skipDisallowed
		}
		return text, ids, skipParse
	}
	return text, ids, ""
}

func skipReason(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "seclang_files_rules"):
		return skipFiles
	case strings.Contains(msg, "reserved"):
		return skipReserved
	case strings.Contains(msg, "disallowed"):
		return skipDisallowed
	case strings.Contains(msg, "does not parse") || strings.Contains(msg, "parsing"):
		return skipParse
	default:
		line := msg
		if i := strings.IndexByte(line, '\n'); i >= 0 {
			line = line[:i]
		}
		if len(line) > 160 {
			line = line[:160]
		}
		return line
	}
}

func denies(text string) bool {
	return strings.Contains(text, ",deny") || strings.Contains(text, ",deny,")
}

func fileFor(crowdsecName string) string {
	if i := strings.LastIndex(crowdsecName, "/"); i >= 0 {
		return crowdsecName[i+1:] + ".yaml"
	}
	return crowdsecName + ".yaml"
}

func plainGet() Probe {
	return Probe{Method: "GET", Path: "/", Headers: [][2]string{{"User-Agent", "kubewaf"}}}
}

// RulesDir is the on-disk hub appsec-rules directory.
func RulesDir() string { return rulesDir() }

// TestsDir is the on-disk hub appsec-tests directory.
func TestsDir() string { return testsDir() }
