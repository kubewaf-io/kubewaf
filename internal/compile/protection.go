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
	"strings"
	"time"

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
)

// ProtectionInput is a Protection plus the custom objects the caller resolved.
// The compiler does not read the API server.
type ProtectionInput struct {
	Namespace string
	Name      string
	Spec      wafv1alpha1.ProtectionSpec
	Rules     []seclangv1alpha1.SecRule
	Actions   []seclangv1alpha1.SecAction
	Includes  []IncludeInput
	// RuleSetRules, RuleSetActions, and RuleSetIncludes come from ruleSetRefs.
	// They are emitted after the pseudo-header exclusion and before postDirectives.
	RuleSetRules    []seclangv1alpha1.SecRule
	RuleSetActions  []seclangv1alpha1.SecAction
	RuleSetIncludes []IncludeInput
	// Exclusions come from ruleSetRefs and same-namespace customRules.
	Exclusions []seclangv1alpha1.Exclusion
	// CRSWinner is "spec.crs" or "namespace/name" after precedence.
	// CRSOverridden are the CRS objects that winner replaced. Their setvars
	// are not emitted; Spec.CRS is already the winner.
	CRSWinner     string
	CRSOverridden []CRSNote
}

// CRSNote names a CRS object that lost precedence.
type CRSNote struct {
	Namespace string
	Name      string
	Paranoia  int32
}

// BuildProtection compiles a Protection to the same bundle shape SecPolicy uses.
// CRS includes are always present. The bundle name is waf.ObjectName so the
// extension policy does not collide with a SecPolicy of the same metadata name.
func BuildProtection(in ProtectionInput) (Bundle, error) {
	if in.Namespace == "" || in.Name == "" {
		return Bundle{}, fmt.Errorf("protection namespace and name are required")
	}
	early, late, err := splitExclusions(in.Exclusions, time.Now())
	if err != nil {
		return Bundle{}, err
	}
	post, err := postLines(in.Spec.PostDirectives)
	if err != nil {
		return Bundle{}, err
	}
	ruleLate, err := ruleSetLines(in)
	if err != nil {
		return Bundle{}, err
	}
	// Generated exclusion lines are not postDirectives. The 64-line cap is the
	// CRD max on that field. Order still covers ruleset removals, exclusions, and postDirectives.
	if err := checkExclusionOrder(append(append(append([]string{}, ruleLate...), late...), post...)); err != nil {
		return Bundle{}, err
	}
	lines := append(late, post...)
	engine := "On"
	if orString(in.Spec.Mode, "Blocking") == "DetectionOnly" {
		engine = "DetectionOnly"
	} else if orString(in.Spec.Mode, "Blocking") != "Blocking" {
		return Bundle{}, fmt.Errorf("mode must be Blocking or DetectionOnly")
	}
	action, err := paranoiaAction(in.Spec.CRS)
	if err != nil {
		return Bundle{}, err
	}
	includes := make([]IncludeInput, 0, 2+len(in.Includes))
	includes = append(includes,
		IncludeInput{Include: virtualInclude("crs-setup", 20, seclangv1alpha1.PlacementBeforeCRS, "@crs-setup.conf")},
		IncludeInput{Include: virtualInclude("owasp", 10, seclangv1alpha1.PlacementAfterCRS, "@owasp_crs/*.conf")},
	)
	includes = append(includes, in.Includes...)
	actions := append([]seclangv1alpha1.SecAction{action}, in.Actions...)
	return Build(Input{
		Policy: seclangv1alpha1.SecPolicy{Spec: seclangv1alpha1.SecPolicySpec{
			TargetRefs:         in.Spec.TargetRefs,
			Engine:             engine,
			Inspection:         orString(in.Spec.Inspection, "RequestOnly"),
			RequestBodyAccess:  in.Spec.RequestBodyAccess,
			ResponseBodyAccess: in.Spec.ResponseBodyAccess,
			PostDirectives:     lines,
			ModuleName:         in.Spec.ModuleName,
			Logging:            in.Spec.Logging,
		},
		},
		Rules:       in.Rules,
		Actions:     actions,
		Includes:    includes,
		SummaryKind: "Protection",
		Early:       early,
		Late:        ruleLate,
	}.withIdentity(in.Namespace, wafv1alpha1.ObjectName(in.Name)))
}

func ruleSetLines(in ProtectionInput) ([]string, error) {
	var lines []string
	for i := range in.RuleSetRules {
		text, err := EmitRule(&in.RuleSetRules[i])
		if err != nil {
			return nil, err
		}
		lines = append(lines, text)
	}
	for i := range in.RuleSetActions {
		// Unconditional ctl removals become compile-time directives. A phase-1
		// SecAction placed after the CRS include would run too late to skip a
		// phase-1 CRS rule such as 921230.
		if directed := ctlDirectives(&in.RuleSetActions[i]); directed != nil {
			lines = append(lines, directed...)
			continue
		}
		text, err := EmitAction(&in.RuleSetActions[i])
		if err != nil {
			return nil, err
		}
		lines = append(lines, text)
	}
	for i := range in.RuleSetIncludes {
		text, err := EmitInclude(&in.RuleSetIncludes[i].Include)
		if err != nil {
			return nil, err
		}
		lines = append(lines, text)
	}
	return lines, nil
}

// ctlDirectives returns compile-time exclusion lines when the SecAction is only
// pass, nolog, and ctl:ruleRemove* actions. Conditional SecRules stay as rules.
func ctlDirectives(action *seclangv1alpha1.SecAction) []string {
	if action.Spec.Actions == nil || action.Spec.Actions.Disruptive == nil || action.Spec.Actions.Disruptive.Type != seclangv1alpha1.Pass {
		return nil
	}
	var lines []string
	for _, n := range action.Spec.Actions.NonDisruptive {
		if n.Type == seclangv1alpha1.Nolog {
			continue
		}
		if n.Type != seclangv1alpha1.Ctl {
			return nil
		}
		line, ok := ctlDirective(n.Value)
		if !ok {
			return nil
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return nil
	}
	return lines
}

func ctlDirective(value string) (string, bool) {
	prefix, rest, ok := strings.Cut(value, "=")
	if !ok || rest == "" {
		return "", false
	}
	switch prefix {
	case "ruleRemoveById":
		return "SecRuleRemoveById " + rest, true
	case "ruleRemoveByTag":
		return "SecRuleRemoveByTag " + rest, true
	case "ruleRemoveTargetByTag":
		tag, variable, ok := strings.Cut(rest, ";")
		if !ok || tag == "" || variable == "" {
			return "", false
		}
		return fmt.Sprintf("SecRuleUpdateTargetByTag %s \"!%s\"", tag, variable), true
	case "ruleRemoveTargetById":
		id, variable, ok := strings.Cut(rest, ";")
		if !ok || id == "" || variable == "" {
			return "", false
		}
		return fmt.Sprintf("SecRuleUpdateTargetById %s \"!%s\"", id, variable), true
	default:
		return "", false
	}
}

func (in Input) withIdentity(namespace, name string) Input {
	in.Policy.Namespace = namespace
	in.Policy.Name = name
	return in
}

func virtualInclude(name string, order int32, placement seclangv1alpha1.Placement, path string) seclangv1alpha1.Include {
	inc := seclangv1alpha1.Include{Spec: seclangv1alpha1.IncludeSpec{
		Order:       order,
		Placement:   placement,
		VirtualPath: path,
	}}
	inc.Name = name
	return inc
}

func paranoiaAction(crs *seclangv1alpha1.CRSSpec) (seclangv1alpha1.SecAction, error) {
	level := int32(1)
	var inbound, outbound *int32
	detection := int32(0)
	if crs != nil {
		if crs.Paranoia != 0 {
			level = crs.Paranoia
		}
		if crs.DetectionParanoia != nil {
			detection = *crs.DetectionParanoia
		}
		inbound = crs.InboundAnomalyThreshold
		outbound = crs.OutboundAnomalyThreshold
	}
	if level < 1 || level > 4 {
		return seclangv1alpha1.SecAction{}, fmt.Errorf("crs.paranoia must be 1 through 4")
	}
	if detection == 0 {
		detection = level
	}
	if detection < level || detection > 4 {
		return seclangv1alpha1.SecAction{}, fmt.Errorf("crs.detectionParanoia must be from %d through 4", level)
	}
	sets := []seclangv1alpha1.NonDisruptiveAction{
		{Type: seclangv1alpha1.Nolog},
		{Type: seclangv1alpha1.Setvar, Value: fmt.Sprintf("tx.blocking_paranoia_level=%d", level)},
		{Type: seclangv1alpha1.Setvar, Value: fmt.Sprintf("tx.detection_paranoia_level=%d", detection)},
	}
	if inbound != nil {
		sets = append(sets, seclangv1alpha1.NonDisruptiveAction{
			Type: seclangv1alpha1.Setvar, Value: fmt.Sprintf("tx.inbound_anomaly_score_threshold=%d", *inbound),
		})
	}
	if outbound != nil {
		sets = append(sets, seclangv1alpha1.NonDisruptiveAction{
			Type: seclangv1alpha1.Setvar, Value: fmt.Sprintf("tx.outbound_anomaly_score_threshold=%d", *outbound),
		})
	}
	extra, err := crsSetvars(crs)
	if err != nil {
		return seclangv1alpha1.SecAction{}, err
	}
	sets = append(sets, extra...)
	action := seclangv1alpha1.SecAction{Spec: seclangv1alpha1.SecActionSpec{
		Order:     30,
		Placement: seclangv1alpha1.PlacementBeforeCRS,
		// 900990 is the id inside @crs-setup.conf. Repeating it makes Coraza reject the
		// filter. 900991 runs after that include and overwrites the same tx variables.
		Metadata: seclangv1alpha1.Metadata{ID: 900991, Phase: 1},
		Actions: &seclangv1alpha1.Actions{
			Disruptive:    &seclangv1alpha1.DisruptiveAction{Type: seclangv1alpha1.Pass},
			NonDisruptive: sets,
		},
	}}
	action.Name = "crs-setup"
	return action, nil
}

// ParseProtection checks the before file and the after file as one configuration.
// SecRuleRemove* and SecRuleUpdate* are not given to Coraza: those directives
// look up a CRS rule id, and the webhook and the operator do not load CRS.
// The remaining lines are one document so a chain and a duplicated rule id
// are visible to Coraza. One WAF per line hides both.
func ParseProtection(bundle Bundle) error {
	if err := ParseFiles(bundle.Before, bundle.Files); err != nil {
		return err
	}
	var exclusions []string
	var body strings.Builder
	for _, line := range strings.Split(bundle.After, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		if strings.HasPrefix(trim, "SecRuleRemove") || strings.HasPrefix(trim, "SecRuleUpdate") {
			exclusions = append(exclusions, trim)
			continue
		}
		body.WriteString(line)
		body.WriteByte('\n')
	}
	if strings.TrimSpace(body.String()) != "" {
		if err := ParseFiles(body.String(), bundle.Files); err != nil {
			return err
		}
	}
	return checkExclusionOrder(exclusions)
}

// ProtectionLines returns the SecLang lines a Protection emits besides selected objects.
// The webhook parses the setup action and postDirectives. Removal lines are
// checked for shape here; Coraza cannot resolve them without the CRS loaded.
func ProtectionLines(spec wafv1alpha1.ProtectionSpec) ([]string, error) {
	action, err := paranoiaAction(spec.CRS)
	if err != nil {
		return nil, err
	}
	text, err := EmitAction(&action)
	if err != nil {
		return nil, err
	}
	lines, err := postLines(spec.PostDirectives)
	if err != nil {
		return nil, err
	}
	if err := checkExclusionOrder(lines); err != nil {
		return nil, err
	}
	return append([]string{text}, lines...), nil
}

// postLines checks postDirectives shape. The cap matches the CRD MaxItems.
// Generated Exclusion lines are not counted here.
func postLines(extra []string) ([]string, error) {
	var lines []string
	for _, line := range extra {
		if strings.TrimSpace(line) == "" || strings.ContainsAny(line, "\n\r") {
			return nil, fmt.Errorf("postDirectives entries must be single lines")
		}
		lines = append(lines, line)
	}
	if len(lines) > 64 {
		return nil, fmt.Errorf("postDirectives has more than 64 lines")
	}
	return lines, nil
}

func splitExclusions(items []seclangv1alpha1.Exclusion, now time.Time) (early, late []string, err error) {
	items, err = DedupeExclusions(items)
	if err != nil {
		return nil, nil, err
	}
	for i := range items {
		compiled, expired, err := CompileExclusion(&items[i], now)
		if err != nil {
			return nil, nil, fmt.Errorf("exclusion %s/%s: %w", items[i].Namespace, items[i].Name, err)
		}
		if expired {
			continue
		}
		early = append(early, compiled.Early...)
		late = append(late, compiled.Late...)
	}
	return early, late, nil
}

// checkExclusionOrder rejects an update of a rule id that an earlier
// SecRuleRemoveById already dropped, including ranges and id lists.
// A line that is not a valid id list is left to ParsePostDirective.
func checkExclusionOrder(lines []string) error {
	removed := map[int]struct{}{}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "SecRuleRemoveById "):
			ids, err := ParseRuleIDs(strings.TrimPrefix(line, "SecRuleRemoveById "), false)
			if err != nil {
				continue
			}
			for _, id := range ids {
				removed[id] = struct{}{}
			}
		case strings.HasPrefix(line, "SecRuleUpdateTargetById "):
			ids, err := ParseRuleIDs(strings.TrimPrefix(line, "SecRuleUpdateTargetById "), true)
			if err != nil {
				continue
			}
			for _, id := range ids {
				if _, gone := removed[id]; gone {
					return fmt.Errorf("SecRuleUpdateTargetById %d follows SecRuleRemoveById %d", id, id)
				}
			}
		}
	}
	return nil
}

func safeToken(s string) bool {
	if s == "" || strings.ContainsAny(s, " \t\n\r\"'") {
		return false
	}
	return true
}
