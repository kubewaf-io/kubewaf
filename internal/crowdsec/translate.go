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

// Package crowdsec translates CrowdSec AppSec rule documents to SecLang.
// Translation calls github.com/crowdsecurity/crowdsec/pkg/appsec/appsec_rule
// from CrowdSec v1.8.3. That package is not internal, imports only the
// standard library and coraza/v3/types, and go mod tidy keeps Coraza v3.8.2.
package crowdsec

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/crowdsecurity/crowdsec/pkg/appsec/appsec_rule"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
)

// kubeWAF writes phase-5 helpers at 980091-980119 (980100 is the block summary),
// requestBodyAccessExceptions ids at 988000-988015, and matched Exclusion ids
// at 989000-998999.
const (
	reservedHelperMin = 980091
	reservedHelperMax = 980119
	reservedBodyMin   = 988000
	reservedBodyMax   = 988015
	reservedExclMin   = 989000
	reservedExclSpan  = 10000
)

var ruleIDPattern = regexp.MustCompile(`\bid:(\d+)`)

// Translator converts one collection spec into SecLang.
type Translator interface {
	Translate(spec wafv1alpha1.CrowdSecCollectionSpec) (string, []uint32, error)
}

// Library is the CrowdSec v1.8.3 AppSec translator.
type Library struct{}

// Default translates with Library.
var Default Translator = Library{}

// Translate converts spec with Default.
func Translate(spec wafv1alpha1.CrowdSecCollectionSpec) (string, []uint32, error) {
	return Default.Translate(spec)
}

// Translate renders seclang_rules and rules[].
func (Library) Translate(spec wafv1alpha1.CrowdSecCollectionSpec) (string, []uint32, error) {
	var lines []string
	var ids []uint32
	for i := range spec.AppsecRules {
		doc := spec.AppsecRules[i]
		if err := cleanText(doc.Name, doc.Description); err != nil {
			return "", nil, fmt.Errorf("appsec rule %s: %w", doc.Name, err)
		}
		for _, line := range doc.SecLangRules {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			found, err := parseRuleIDs(line)
			if err != nil {
				return "", nil, fmt.Errorf("appsec rule %s: %w", doc.Name, err)
			}
			ids = append(ids, found...)
			lines = append(lines, line)
		}
		for j := range doc.Rules {
			rule := toCustom(doc.Rules[j])
			rule.Severity = doc.Severity
			text, got, err := rule.Convert(appsec_rule.ModsecurityRuleType, doc.Name, doc.Description, j)
			if err != nil {
				return "", nil, fmt.Errorf("appsec rule %s: %w", doc.Name, err)
			}
			if strings.TrimSpace(text) == "" {
				return "", nil, fmt.Errorf("appsec rule %s: translation produced no SecLang", doc.Name)
			}
			ids = append(ids, got...)
			for _, line := range strings.Split(text, "\n") {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				lines = append(lines, line)
			}
		}
	}
	if err := checkIDs(ids); err != nil {
		return "", nil, err
	}
	return strings.Join(lines, "\n"), ids, nil
}

func toCustom(in wafv1alpha1.AppSecRuleItem) appsec_rule.CustomRule {
	out := appsec_rule.CustomRule{
		Name:      in.Name,
		Severity:  in.Severity,
		Zones:     append([]string(nil), in.Zones...),
		Variables: append([]string(nil), in.Variables...),
		Transform: append([]string(nil), in.Transform...),
		BodyType:  in.BodyType,
	}
	if in.Match != nil {
		out.Match = appsec_rule.Match{Type: in.Match.Type, Value: in.Match.Value, Not: in.Match.Not}
	}
	for i := range in.And {
		out.And = append(out.And, toCustom(in.And[i]))
	}
	for i := range in.Or {
		out.Or = append(out.Or, toCustom(in.Or[i]))
	}
	return out
}

func cleanText(name, description string) error {
	if strings.ContainsAny(name, "'\r\n") || strings.ContainsAny(description, "'\r\n") {
		return fmt.Errorf("name and description cannot contain a single quote or a newline")
	}
	return nil
}

func parseRuleIDs(line string) ([]uint32, error) {
	var ids []uint32
	for _, m := range ruleIDPattern.FindAllStringSubmatch(line, -1) {
		n, err := strconv.ParseUint(m[1], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("rule id %s: %w", m[1], err)
		}
		ids = append(ids, uint32(n))
	}
	return ids, nil
}

func checkIDs(ids []uint32) error {
	seen := map[uint32]struct{}{}
	for _, id := range ids {
		if _, ok := seen[id]; ok {
			return fmt.Errorf("rule id %d is repeated", id)
		}
		seen[id] = struct{}{}
		if reserved(id) {
			return fmt.Errorf("rule id %d is reserved by kubeWAF", id)
		}
	}
	return nil
}

// ReservedID reports a SecLang id kubeWAF writes itself.
func ReservedID(id uint32) bool { return reserved(id) }

func reserved(id uint32) bool {
	if id >= reservedHelperMin && id <= reservedHelperMax {
		return true
	}
	if id >= reservedBodyMin && id <= reservedBodyMax {
		return true
	}
	return id >= reservedExclMin && id < reservedExclMin+reservedExclSpan
}
