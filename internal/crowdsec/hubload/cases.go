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
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"

	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	"github.com/kubewaf-io/kubewaf/internal/compile"
	"github.com/kubewaf-io/kubewaf/internal/crowdsec"
	"github.com/kubewaf-io/kubewaf/internal/cscconvert"
)

// HubCommit is the crowdsecurity/hub commit these rules were copied from.
const HubCommit = "f94a27a76ee230cadce04a294a6f048fa0910b54"

const (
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
	out, err := cscconvert.Convert([]string{rulesDir()}, cscconvert.Options{
		AllowedNamespaces: wafv1alpha1.AllowedNamespaces{From: wafv1alpha1.NamespacesFromSame},
		DataDir:           dataDir(),
	})
	if err != nil {
		return nil, err
	}
	byFile := map[string]wafv1alpha1.CrowdSecCollection{}
	for i := range out.Collections {
		col := out.Collections[i]
		if len(col.Spec.AppsecRules) != 1 {
			return nil, fmt.Errorf("%s: expected one appsec rule", col.Name)
		}
		byFile[fileFor(col.Spec.AppsecRules[0].Name)] = col
	}
	tests, err := indexTests()
	if err != nil {
		return nil, err
	}
	var cases []Case
	for _, src := range out.Sources {
		col := byFile[src.File]
		if col.Name == "" {
			col.Name = src.DNS
		}
		c := Case{File: src.File, Collection: col, Install: true}
		text, ids, reason := "", []uint32(nil), ""
		if col.Name != "" {
			text, ids, reason = translate(col.Spec)
		}
		if src.SecLang != "" {
			if text != "" {
				text += "\n"
			}
			text += src.SecLang
			ids = append(ids, ruleIDs(src.SecLang)...)
		}
		c.Text, c.IDs = text, ids
		switch {
		case src.Skip != "" && strings.TrimSpace(text) == "":
			c.Skip = src.Skip
			c.Install = false
		case reason != "":
			c.Skip = reason
			c.Install = false
		case strings.TrimSpace(text) == "":
			c.Skip = skipData
			c.Install = false
		case !denies(text):
			c.Skip = skipNoDeny
		case matches(text, plainGet()):
			c.Skip = skipPlain
			c.Install = false
		default:
			rule := wafv1alpha1.AppSecRule{Name: src.Name}
			if len(col.Spec.AppsecRules) == 1 {
				rule = col.Spec.AppsecRules[0]
			}
			c.Probe = firstProbe(text, rule, tests[src.File])
			if c.Probe == nil {
				c.Skip = skipNoProbe
			}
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

func dataDir() string {
	return filepath.Join(filepath.Dir(rulesDir()), "..", "..", "hub-data")
}

func ruleIDs(text string) []uint32 {
	var ids []uint32
	for _, m := range regexp.MustCompile(`\bid:(\d+)`).FindAllStringSubmatch(text, -1) {
		n, err := strconv.ParseUint(m[1], 10, 32)
		if err != nil {
			continue
		}
		ids = append(ids, uint32(n))
	}
	return ids
}

func skipReason(err error) string {
	msg := err.Error()
	switch {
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
