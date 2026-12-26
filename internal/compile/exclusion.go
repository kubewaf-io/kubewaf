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

package compile

import (
	"fmt"
	"hash/fnv"
	"regexp"
	"strconv"
	"strings"
	"time"

	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
)

const (
	// ExclusionRuleIDBase is the first generated id for a matched Exclusion.
	// The span sits above CRS 9xxxxx rules and the 980xxx operator range.
	ExclusionRuleIDBase = 989000
	exclusionRuleIDSpan = 10000
)

var (
	targetCollection = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	bareTargets      = map[string]struct{}{
		"ARGS": {}, "ARGS_GET": {}, "ARGS_POST": {}, "ARGS_NAMES": {},
		"REQUEST_HEADERS": {}, "REQUEST_HEADERS_NAMES": {},
		"REQUEST_BODY": {}, "REQUEST_COOKIES": {}, "REQUEST_COOKIES_NAMES": {},
		"XML": {}, "JSON": {},
	}
)

// CompiledExclusion is the SecLang for one Exclusion.
// Early is a phase-1 rule placed before Include @owasp_crs.
// Late is a load-time directive placed after that include.
type CompiledExclusion struct {
	Early  []string
	Late   []string
	RuleID int
}

// ExclusionRuleID is a stable id for namespace/name inside the reserved span.
func ExclusionRuleID(namespace, name string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(namespace + "/" + name))
	return ExclusionRuleIDBase + int(h.Sum32()%exclusionRuleIDSpan)
}

// DedupeExclusions keeps the first object for each namespace/name.
// The same Exclusion selected from customRules and a RuleSet is one rule.
// Two different matched exclusions that hash to one phase-1 id are rejected.
// The returned list is name-unique even when the id check fails, so a caller
// can still score it.
func DedupeExclusions(items []wafv1alpha1.Exclusion) ([]wafv1alpha1.Exclusion, error) {
	seen := map[string]struct{}{}
	ids := map[int]string{}
	out := make([]wafv1alpha1.Exclusion, 0, len(items))
	var collision error
	for i := range items {
		key := items[i].Namespace + "/" + items[i].Name
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		if exclusionMatched(items[i].Spec) {
			id := ExclusionRuleID(items[i].Namespace, items[i].Name)
			if prev, ok := ids[id]; ok && collision == nil {
				collision = fmt.Errorf("id %d is used by %s and %s", id, prev, key)
			}
			ids[id] = key
		}
		out = append(out, items[i])
	}
	return out, collision
}

func exclusionMatched(spec wafv1alpha1.ExclusionSpec) bool {
	return spec.Match != nil && (len(spec.Match.Paths) > 0 || len(spec.Match.Methods) > 0)
}

// ValidateExclusion checks shape that CEL cannot see: target syntax, path
// regex, and never-excludable rule ids.
func ValidateExclusion(obj *wafv1alpha1.Exclusion) error {
	if obj == nil {
		return fmt.Errorf("nil Exclusion")
	}
	spec := obj.Spec
	hasIDs := len(spec.Rules.IDs) > 0
	hasTags := len(spec.Rules.Tags) > 0
	if hasIDs == hasTags {
		return fmt.Errorf("rules sets ids or tags, not both")
	}
	for _, id := range spec.Rules.IDs {
		if id < 1 {
			return fmt.Errorf("rules.ids must be positive")
		}
		if ProtectedRule(int(id)) {
			return fmt.Errorf("rule %d cannot be excluded; core scoring and operator rules stay in the bundle", id)
		}
	}
	for _, tag := range spec.Rules.Tags {
		if !safeToken(tag) {
			return fmt.Errorf("rules.tags entry %q is not a single token", tag)
		}
	}
	for _, target := range spec.Targets {
		if err := validTarget(target); err != nil {
			return err
		}
	}
	return validateMatch(spec.Match)
}

func validateMatch(match *wafv1alpha1.ExclusionMatch) error {
	if match == nil {
		return nil
	}
	for _, path := range match.Paths {
		n := 0
		if path.Exact != "" {
			n++
		}
		if path.Prefix != "" {
			n++
		}
		if path.Regex != "" {
			n++
		}
		if n != 1 {
			return fmt.Errorf("each path sets exactly one of exact, prefix, or regex")
		}
		if path.Regex != "" {
			if _, err := regexp.Compile(path.Regex); err != nil {
				return fmt.Errorf("path regex %q: %w", path.Regex, err)
			}
		}
	}
	return nil
}

// CompileExclusion renders one Exclusion. Expired objects produce no lines.
func CompileExclusion(obj *wafv1alpha1.Exclusion, now time.Time) (CompiledExclusion, bool, error) {
	if err := ValidateExclusion(obj); err != nil {
		return CompiledExclusion{}, false, err
	}
	if obj.Spec.ExpiresAt != nil && !obj.Spec.ExpiresAt.After(now) {
		return CompiledExclusion{}, true, nil
	}
	matched := exclusionMatched(obj.Spec)
	if !matched {
		return CompiledExclusion{Late: loadTimeLines(obj.Spec)}, false, nil
	}
	id := ExclusionRuleID(obj.Namespace, obj.Name)
	text, err := matchedRule(id, obj.Spec)
	if err != nil {
		return CompiledExclusion{}, false, err
	}
	return CompiledExclusion{Early: []string{text}, RuleID: id}, false, nil
}

func loadTimeLines(spec wafv1alpha1.ExclusionSpec) []string {
	var lines []string
	if len(spec.Targets) == 0 {
		for _, id := range spec.Rules.IDs {
			lines = append(lines, fmt.Sprintf("SecRuleRemoveById %d", id))
		}
		for _, tag := range spec.Rules.Tags {
			lines = append(lines, "SecRuleRemoveByTag "+tag)
		}
		return lines
	}
	for _, id := range spec.Rules.IDs {
		for _, target := range spec.Targets {
			lines = append(lines, fmt.Sprintf("SecRuleUpdateTargetById %d \"!%s\"", id, target))
		}
	}
	for _, tag := range spec.Rules.Tags {
		for _, target := range spec.Targets {
			lines = append(lines, fmt.Sprintf("SecRuleUpdateTargetByTag %s \"!%s\"", tag, target))
		}
	}
	return lines
}

func matchedRule(id int, spec wafv1alpha1.ExclusionSpec) (string, error) {
	ctls, err := ctlActions(spec)
	if err != nil {
		return "", err
	}
	return matchedCtlRule(id, spec.Match, ctls)
}

func matchedCtlRule(id int, match *wafv1alpha1.ExclusionMatch, ctls string) (string, error) {
	paths, methods := "", ""
	var err error
	if match != nil {
		paths, err = pathRegex(match.Paths)
		if err != nil {
			return "", err
		}
		methods = methodRegex(match.Methods)
	}
	switch {
	case paths != "" && methods != "":
		head := fmt.Sprintf("id:%d,phase:1,pass,nolog,chain", id)
		return fmt.Sprintf("SecRule REQUEST_FILENAME \"@rx %s\" \"%s\"\nSecRule REQUEST_METHOD \"@rx %s\" \"t:none,%s\"", paths, head, methods, ctls), nil
	case paths != "":
		return fmt.Sprintf("SecRule REQUEST_FILENAME \"@rx %s\" \"id:%d,phase:1,pass,nolog,%s\"", paths, id, ctls), nil
	default:
		return fmt.Sprintf("SecRule REQUEST_METHOD \"@rx %s\" \"id:%d,phase:1,pass,nolog,%s\"", methods, id, ctls), nil
	}
}

func ctlActions(spec wafv1alpha1.ExclusionSpec) (string, error) {
	var parts []string
	add := func(raw string) error {
		quoted, err := quoteActionValue(raw)
		if err != nil {
			return err
		}
		parts = append(parts, "ctl:"+quoted)
		return nil
	}
	if len(spec.Targets) == 0 {
		for _, id := range spec.Rules.IDs {
			if err := add("ruleRemoveById=" + strconv.Itoa(int(id))); err != nil {
				return "", err
			}
		}
		for _, tag := range spec.Rules.Tags {
			if err := add("ruleRemoveByTag=" + tag); err != nil {
				return "", err
			}
		}
		return strings.Join(parts, ","), nil
	}
	for _, id := range spec.Rules.IDs {
		for _, target := range spec.Targets {
			if err := add(fmt.Sprintf("ruleRemoveTargetById=%d;%s", id, target)); err != nil {
				return "", err
			}
		}
	}
	for _, tag := range spec.Rules.Tags {
		for _, target := range spec.Targets {
			if err := add("ruleRemoveTargetByTag=" + tag + ";" + target); err != nil {
				return "", err
			}
		}
	}
	return strings.Join(parts, ","), nil
}

func pathRegex(paths []wafv1alpha1.ExclusionPath) (string, error) {
	var parts []string
	for _, path := range paths {
		switch {
		case path.Exact != "":
			parts = append(parts, "^"+regexp.QuoteMeta(path.Exact)+"$")
		case path.Prefix != "":
			// Gateway-style prefix: "/" matches every path. A trailing slash
			// already ends on a segment. Otherwise /api must not match /apiv2.
			quoted := regexp.QuoteMeta(path.Prefix)
			switch {
			case path.Prefix == "/":
				parts = append(parts, "^/")
			case strings.HasSuffix(path.Prefix, "/"):
				parts = append(parts, "^"+quoted)
			default:
				parts = append(parts, "^"+quoted+"(?:/|$)")
			}
		case path.Regex != "":
			if _, err := regexp.Compile(path.Regex); err != nil {
				return "", fmt.Errorf("path regex %q: %w", path.Regex, err)
			}
			parts = append(parts, path.Regex)
		}
	}
	if len(parts) == 0 {
		return "", nil
	}
	if len(parts) == 1 {
		return parts[0], nil
	}
	return "(?:" + strings.Join(parts, "|") + ")", nil
}

func methodRegex(methods []string) string {
	if len(methods) == 0 {
		return ""
	}
	escaped := make([]string, len(methods))
	for i, method := range methods {
		escaped[i] = regexp.QuoteMeta(method)
	}
	return "^(?:" + strings.Join(escaped, "|") + ")$"
}

func validTarget(target string) error {
	if _, bare := bareTargets[target]; bare || !strings.Contains(target, ":") {
		return fmt.Errorf("target %q must be collection:key; a bare collection such as ARGS is not an exclusion", target)
	}
	col, key, _ := strings.Cut(target, ":")
	if !targetCollection.MatchString(col) || key == "" || strings.ContainsAny(target, " \t\"'") {
		return fmt.Errorf("target %q must be collection:key", target)
	}
	return nil
}

// SoonestExpiry is how long until the next referenced exclusion expires.
// Zero means nothing is waiting to expire.
func SoonestExpiry(items []wafv1alpha1.Exclusion, now time.Time) time.Duration {
	var soonest time.Duration
	for i := range items {
		if items[i].Spec.ExpiresAt == nil {
			continue
		}
		wait := items[i].Spec.ExpiresAt.Sub(now)
		if wait <= 0 {
			continue
		}
		if soonest == 0 || wait < soonest {
			soonest = wait
		}
	}
	return soonest
}

// Expired reports whether the exclusion is past expiresAt.
func Expired(obj *wafv1alpha1.Exclusion, now time.Time) bool {
	return obj != nil && obj.Spec.ExpiresAt != nil && !obj.Spec.ExpiresAt.After(now)
}
