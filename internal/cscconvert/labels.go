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
	"sort"
	"strconv"
	"strings"

	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	"k8s.io/apimachinery/pkg/util/validation"
)

const crowdsecMetaPrefix = "crowdsec.kubewaf.io/"

// ruleMeta maps CrowdSec appsec-rule labels onto Kubernetes metadata.
// A key is set only when every rule has the same value. The free-text label
// is an annotation. A classification prefix with more than one value, or
// values the rules do not share, stays out of labels.
func ruleMeta(rules []wafv1alpha1.AppSecRule) (map[string]string, map[string]string) {
	if len(rules) == 0 {
		return nil, nil
	}
	labels := map[string]string{}
	annotations := map[string]string{}
	setAgreed(labels, "behavior", rules, pickBehavior, sanitizeLabelValue)
	setAgreed(labels, "confidence", rules, pickConfidence, validLabelValue)
	setAgreed(labels, "service", rules, pickService, sanitizeLabelValue)
	setAgreed(labels, "spoofable", rules, pickSpoofable, validLabelValue)
	setAgreed(labels, "type", rules, pickType, sanitizeLabelValue)
	for key, value := range classificationLabels(rules) {
		labels[key] = value
	}
	if list := classificationAnnotation(rules); list != "" {
		annotations[crowdsecMetaPrefix+"classification"] = list
	}
	if text, ok := agree(rules, pickText, keepRaw); ok {
		annotations[crowdsecMetaPrefix+"label"] = text
	}
	return nilIfEmpty(labels), nilIfEmpty(annotations)
}

func setAgreed(dst map[string]string, name string, rules []wafv1alpha1.AppSecRule, pick func(*wafv1alpha1.AppSecLabels) (string, bool), clean func(string) (string, bool)) {
	if value, ok := agree(rules, pick, clean); ok {
		dst[crowdsecMetaPrefix+name] = value
	}
}

func nilIfEmpty(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	return m
}

func agree(rules []wafv1alpha1.AppSecRule, pick func(*wafv1alpha1.AppSecLabels) (string, bool), clean func(string) (string, bool)) (string, bool) {
	if len(rules) == 0 {
		return "", false
	}
	var got string
	for i := range rules {
		if rules[i].Labels == nil {
			return "", false
		}
		raw, ok := pick(rules[i].Labels)
		if !ok {
			return "", false
		}
		value, ok := clean(raw)
		if !ok || value == "" {
			return "", false
		}
		if i > 0 && value != got {
			return "", false
		}
		got = value
	}
	return got, true
}

func pickBehavior(labels *wafv1alpha1.AppSecLabels) (string, bool) {
	return nonempty(labels.Behavior)
}

func pickService(labels *wafv1alpha1.AppSecLabels) (string, bool) {
	return nonempty(labels.Service)
}

func pickType(labels *wafv1alpha1.AppSecLabels) (string, bool) {
	return nonempty(labels.Type)
}

func pickText(labels *wafv1alpha1.AppSecLabels) (string, bool) {
	return nonempty(labels.Label)
}

func nonempty(value string) (string, bool) {
	if value == "" {
		return "", false
	}
	return value, true
}

func pickConfidence(labels *wafv1alpha1.AppSecLabels) (string, bool) {
	return formatInt(labels.Confidence)
}

func pickSpoofable(labels *wafv1alpha1.AppSecLabels) (string, bool) {
	return formatInt(labels.Spoofable)
}

func formatInt(n *int32) (string, bool) {
	if n == nil {
		return "", false
	}
	return strconv.FormatInt(int64(*n), 10), true
}

func keepRaw(value string) (string, bool) {
	return value, value != ""
}

func validLabelValue(value string) (string, bool) {
	if value == "" || len(validation.IsValidLabelValue(value)) > 0 {
		return "", false
	}
	return value, true
}

// sanitizeLabelValue rewrites a CrowdSec label into a Kubernetes label value.
// Characters outside [A-Za-z0-9._-] become '_'. The result is at most 63
// characters and starts and ends with an alphanumeric. Empty means drop it.
func sanitizeLabelValue(value string) (string, bool) {
	if value == "" {
		return "", false
	}
	var b strings.Builder
	b.Grow(len(value))
	for _, r := range value {
		if isLabelRune(r) {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	cleaned := strings.TrimFunc(b.String(), notAlnum)
	if len(cleaned) > validation.LabelValueMaxLength {
		cleaned = strings.TrimRightFunc(cleaned[:validation.LabelValueMaxLength], notAlnum)
	}
	return validLabelValue(cleaned)
}

func isLabelRune(r rune) bool {
	return isAlnum(r) || r == '.' || r == '_' || r == '-'
}

func isAlnum(r rune) bool {
	return (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
}

func notAlnum(r rune) bool {
	return !isAlnum(r)
}

func classificationLabels(rules []wafv1alpha1.AppSecRule) map[string]string {
	_, perRule, _ := classIndex(rules)
	labels := map[string]string{}
	for _, prefix := range classPrefixes {
		value, ok := singleClass(perRule, prefix)
		if ok {
			labels[crowdsecMetaPrefix+prefix] = value
		}
	}
	for key, value := range presenceLabels(perRule) {
		labels[key] = value
	}
	return labels
}

// presenceLabels sets crowdsec.kubewaf.io/<prefix>-<id> to "true" for every
// classification value shared by every rule. The name is lowercase. A leading
// cve-, cwe-, or attack- on the id is removed so the key is cve-2024-4577,
// not cve-cve-2024-4577. The name is at most 63 characters.
func presenceLabels(perRule []map[string][]string) map[string]string {
	if len(perRule) == 0 {
		return nil
	}
	counts := map[string]int{}
	for _, groups := range perRule {
		seen := map[string]struct{}{}
		for prefix, values := range groups {
			for _, value := range values {
				if value == "" {
					continue
				}
				key, ok := presenceKey(prefix, value)
				if !ok {
					continue
				}
				if _, dup := seen[key]; dup {
					continue
				}
				seen[key] = struct{}{}
				counts[key]++
			}
		}
	}
	labels := map[string]string{}
	for key, n := range counts {
		if n == len(perRule) {
			labels[key] = "true"
		}
	}
	return labels
}

func presenceKey(prefix, value string) (string, bool) {
	id := strings.ToLower(value)
	for _, sep := range []string{"-", "_", "."} {
		lead := prefix + sep
		if strings.HasPrefix(id, lead) {
			id = strings.TrimPrefix(id, lead)
			break
		}
	}
	if id == "" {
		return "", false
	}
	name, ok := sanitizeLabelValue(prefix + "-" + id)
	if !ok {
		return "", false
	}
	full := crowdsecMetaPrefix + name
	if len(validation.IsQualifiedName(full)) > 0 {
		return "", false
	}
	return full, true
}

// classificationAnnotation is the sorted classification list when it does not
// fit in labels: a prefix is repeated, rules disagree, or a prefix is unknown.
func classificationAnnotation(rules []wafv1alpha1.AppSecRule) string {
	seen, perRule, fullyKnown := classIndex(rules)
	if len(seen) == 0 || (fullyKnown && classCovered(perRule)) {
		return ""
	}
	list := make([]string, 0, len(seen))
	for entry := range seen {
		list = append(list, entry)
	}
	sort.Strings(list)
	return strings.Join(list, ",")
}

var classPrefixes = []string{"attack", "cve", "cwe"}

func classCovered(perRule []map[string][]string) bool {
	for _, prefix := range classPrefixes {
		if _, ok := singleClass(perRule, prefix); ok {
			continue
		}
		if classPrefixUsed(perRule, prefix) {
			return false
		}
	}
	return true
}

func classIndex(rules []wafv1alpha1.AppSecRule) (map[string]struct{}, []map[string][]string, bool) {
	seen := map[string]struct{}{}
	perRule := make([]map[string][]string, len(rules))
	fullyKnown := true
	for i := range rules {
		groups := map[string][]string{}
		if rules[i].Labels != nil {
			for _, entry := range rules[i].Labels.Classification {
				entry = strings.TrimSpace(entry)
				if entry == "" {
					continue
				}
				seen[entry] = struct{}{}
				prefix, value, ok := splitClass(entry)
				if !ok {
					fullyKnown = false
					continue
				}
				clean, ok := sanitizeLabelValue(value)
				if !ok {
					fullyKnown = false
					groups[prefix] = appendUnique(groups[prefix], "")
					continue
				}
				groups[prefix] = appendUnique(groups[prefix], clean)
			}
		}
		perRule[i] = groups
	}
	return seen, perRule, fullyKnown
}

func splitClass(entry string) (string, string, bool) {
	rawPrefix, value, ok := strings.Cut(entry, ".")
	if !ok || strings.TrimSpace(value) == "" {
		return "", "", false
	}
	prefix := strings.ToLower(strings.TrimSpace(rawPrefix))
	value = strings.TrimSpace(value)
	switch prefix {
	case "cwe":
		value = canonicalCWE(value)
	case "attack", "cve":
	default:
		return "", "", false
	}
	if value == "" {
		return "", "", false
	}
	return prefix, value, true
}

// canonicalCWE accepts cwe.CWE-22 and the hub form CWE.22.
func canonicalCWE(value string) string {
	lower := strings.ToLower(value)
	if strings.HasPrefix(lower, "cwe-") || strings.HasPrefix(lower, "cwe_") || strings.HasPrefix(lower, "cwe.") {
		rest := value[4:]
		if rest == "" {
			return ""
		}
		return "CWE-" + rest
	}
	if isDigits(value) {
		return "CWE-" + value
	}
	return value
}

func isDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func appendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func singleClass(perRule []map[string][]string, prefix string) (string, bool) {
	if len(perRule) == 0 {
		return "", false
	}
	var got string
	for i, groups := range perRule {
		values := groups[prefix]
		if len(values) != 1 || values[0] == "" {
			return "", false
		}
		if i > 0 && values[0] != got {
			return "", false
		}
		got = values[0]
	}
	return got, true
}

func classPrefixUsed(perRule []map[string][]string, prefix string) bool {
	for _, groups := range perRule {
		if len(groups[prefix]) > 0 {
			return true
		}
	}
	return false
}
