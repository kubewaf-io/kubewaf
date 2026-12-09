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

// Package score turns a Protection spec into a 0-100 posture score.
// Runtime signals (blocks per 1k requests, reported false positives) are out
// of scope. TODO: fold those in once the operator can see per-rule matches
// without an Envoy control-plane integration. See docs/shared-rules.md.
package score

import (
	"io/fs"
	"strconv"
	"strings"
	"sync"
	"time"

	crs4 "github.com/corazawaf/coraza-coreruleset/v4"
	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

// Weights is the only table the score uses.
// Removal columns are CRITICAL, ERROR, WARNING, NOTICE.
// A lower paranoia level costs more, because those rules are the floor.
// An unknown CRS id costs UnknownRemoval.
// Replacing a CRS with a lower paranoia level costs ParanoiaDecrease once
// per overridden object. An override that does not lower paranoia costs nothing.
var Weights = struct {
	Paranoia         [5]int
	Blocking         int
	DetectionOnly    int
	Full             int
	RequestOnly      int
	RequestBody      int
	ResponseBody     int
	Baseline         int
	TagExclusion     int
	IDExclusion      int
	PathExclusion    int
	UnknownRemoval   int
	ParanoiaDecrease int
	Removal          [5][4]int
}{
	Paranoia:         [5]int{0, 10, 20, 30, 40},
	Blocking:         8,
	DetectionOnly:    2,
	Full:             6,
	RequestOnly:      2,
	RequestBody:      3,
	ResponseBody:     3,
	Baseline:         10,
	TagExclusion:     5,
	IDExclusion:      2,
	PathExclusion:    1,
	UnknownRemoval:   3,
	ParanoiaDecrease: 2,
	Removal: [5][4]int{
		{},
		{8, 7, 5, 4},
		{6, 5, 4, 3},
		{4, 3, 3, 2},
		{2, 2, 1, 1},
	},
}

var protectionScore = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "kubewaf_protection_score",
	Help: "Static WAF posture score for a Protection, from 0 to 100.",
}, []string{"namespace", "protection"})

func init() {
	ctrlmetrics.Registry.MustRegister(protectionScore)
}

// Set records the gauge for one Protection.
func Set(namespace, name string, value int32) {
	protectionScore.WithLabelValues(namespace, name).Set(float64(value))
}

// Delete drops the gauge when the Protection is deleted.
func Delete(namespace, name string) {
	protectionScore.DeleteLabelValues(namespace, name)
}

// Included is one resolved RuleSet.
type Included struct {
	Kind      string
	Namespace string
	Name      string
	Labels    map[string]string
}

// Input is the static posture. Rules and Actions are the resolved objects,
// including custom rules and ruleSetRefs.
type Input struct {
	Spec       wafv1alpha1.ProtectionSpec
	Sets       []Included
	Rules      []seclangv1alpha1.SecRule
	Actions    []seclangv1alpha1.SecAction
	Exclusions []seclangv1alpha1.Exclusion
	// CRSWinner is "spec.crs" or "namespace/name". Overridden are CRS objects
	// that winner replaced. A decrease in paranoia costs Weights.ParanoiaDecrease
	// per overridden object. An override that does not lower paranoia is an
	// info finding and costs nothing.
	CRSWinner  string
	Overridden []OverriddenCRS
}

// OverriddenCRS is a CRS object replaced by a higher-precedence source.
type OverriddenCRS struct {
	Namespace string
	Name      string
	Paranoia  int32
}

// Result is the clamped score and the findings that explain it.
type Result struct {
	Value    int32
	Grade    string
	Findings []wafv1alpha1.Finding
}

// Compute scores one Protection. The published value is clamped to 0-100.
// Findings keep the unclamped points.
func Compute(in Input) Result {
	var findings []wafv1alpha1.Finding
	add := func(points int, reason string, id *int32) {
		if points == 0 {
			return
		}
		findings = append(findings, wafv1alpha1.Finding{Points: int32(points), Reason: reason, RuleID: id})
	}

	level := int32(1)
	if in.Spec.CRS != nil && in.Spec.CRS.Paranoia != 0 {
		level = in.Spec.CRS.Paranoia
	}
	if level < 1 || level > 4 {
		level = 1
	}
	add(Weights.Paranoia[level], "paranoia "+strconv.Itoa(int(level)), nil)
	findings = append(findings, crsOverrideFindings(in, level)...)

	mode := in.Spec.Mode
	if mode == "" {
		mode = "Blocking"
	}
	if mode == "DetectionOnly" {
		add(Weights.DetectionOnly, "DetectionOnly", nil)
	} else {
		add(Weights.Blocking, "Blocking", nil)
	}
	inspection := in.Spec.Inspection
	if inspection == "" {
		inspection = "RequestOnly"
	}
	if inspection == "Full" {
		add(Weights.Full, "Full inspection", nil)
	} else {
		add(Weights.RequestOnly, "RequestOnly inspection", nil)
	}
	if boolDefault(in.Spec.RequestBodyAccess, true) {
		add(Weights.RequestBody, "request body access", nil)
	}
	if boolDefault(in.Spec.ResponseBodyAccess, false) {
		add(Weights.ResponseBody, "response body access", nil)
	}
	if baseline(in.Sets) {
		add(Weights.Baseline, "baseline RuleSet applied", nil)
	}

	seen := map[int]struct{}{}
	for i := range in.Exclusions {
		findings = append(findings, exclusionFindings(&in.Exclusions[i], seen)...)
	}
	for _, line := range in.Spec.PostDirectives {
		findings = append(findings, directiveFindings(line, false, seen)...)
	}
	for i := range in.Actions {
		findings = append(findings, actionFindings(&in.Actions[i], false, seen)...)
	}
	for i := range in.Rules {
		findings = append(findings, ruleFindings(&in.Rules[i], seen)...)
	}

	sum := 0
	for _, f := range findings {
		sum += int(f.Points)
	}
	if sum < 0 {
		sum = 0
	}
	if sum > 100 {
		sum = 100
	}
	return Result{Value: int32(sum), Grade: grade(int32(sum)), Findings: findings}
}

func crsOverrideFindings(in Input, level int32) []wafv1alpha1.Finding {
	if in.CRSWinner == "" || len(in.Overridden) == 0 {
		return nil
	}
	var out []wafv1alpha1.Finding
	for _, o := range in.Overridden {
		name := o.Namespace + "/" + o.Name
		out = append(out, wafv1alpha1.Finding{
			Points: 0,
			Reason: "CRSOverridden " + name + " by " + in.CRSWinner,
		})
		over := o.Paranoia
		if over == 0 {
			over = 1
		}
		if level < over {
			out = append(out, wafv1alpha1.Finding{
				Points: int32(-Weights.ParanoiaDecrease),
				Reason: "CRS paranoia decreased versus " + name,
			})
		}
	}
	return out
}

func exclusionFindings(obj *seclangv1alpha1.Exclusion, seen map[int]struct{}) []wafv1alpha1.Finding {
	if obj.Spec.ExpiresAt != nil && !obj.Spec.ExpiresAt.Time.After(time.Now()) {
		return nil
	}
	name := obj.Namespace + "/" + obj.Name
	scoped := obj.Spec.Match != nil && (len(obj.Spec.Match.Paths) > 0 || len(obj.Spec.Match.Methods) > 0) && len(obj.Spec.Targets) > 0
	if scoped {
		return []wafv1alpha1.Finding{{
			Points: int32(-Weights.PathExclusion),
			Reason: "path-scoped exclusion " + name,
		}}
	}
	var out []wafv1alpha1.Finding
	for _, id := range obj.Spec.Rules.IDs {
		points := removalPoints(int(id), seen)
		if points == 0 {
			continue
		}
		id32 := id
		out = append(out, wafv1alpha1.Finding{
			Points: int32(-points), Reason: "exclusion " + name + " " + removalReason(int(id)), RuleID: &id32,
		})
	}
	for _, tag := range obj.Spec.Rules.Tags {
		out = append(out, wafv1alpha1.Finding{
			Points: int32(-Weights.TagExclusion), Reason: "exclusion " + name + " removes tag " + tag,
		})
	}
	return out
}

func grade(v int32) string {
	switch {
	case v >= 90:
		return "A"
	case v >= 75:
		return "B"
	case v >= 60:
		return "C"
	case v >= 40:
		return "D"
	default:
		return "F"
	}
}

func baseline(sets []Included) bool {
	for _, s := range sets {
		if s.Kind != seclangv1alpha1.KindRuleSet {
			continue
		}
		if s.Name == "baseline" || s.Labels["kubewaf.io/tier"] == "baseline" {
			return true
		}
	}
	return false
}

func boolDefault(v *bool, def bool) bool {
	if v == nil {
		return def
	}
	return *v
}

func int32ptr(v int32) *int32 { return &v }

func removalPoints(id int, seen map[int]struct{}) int {
	if id < 1 {
		return 0
	}
	if _, ok := seen[id]; ok {
		return 0
	}
	seen[id] = struct{}{}
	pl, sev, ok := crsMeta(id)
	if !ok {
		return Weights.UnknownRemoval
	}
	col := severityColumn(sev)
	if pl < 1 || pl > 4 || col < 0 {
		return Weights.UnknownRemoval
	}
	return Weights.Removal[pl][col]
}

func removalReason(id int) string {
	pl, sev, ok := crsMeta(id)
	if !ok {
		return "removes " + strconv.Itoa(id)
	}
	return "removes " + strconv.Itoa(id) + " (PL" + strconv.Itoa(pl) + " " + strings.ToLower(sev) + ")"
}

func severityColumn(sev string) int {
	switch strings.ToUpper(sev) {
	case "CRITICAL":
		return 0
	case "ERROR":
		return 1
	case "WARNING":
		return 2
	case "NOTICE":
		return 3
	default:
		return -1
	}
}

func directiveFindings(line string, pathScoped bool, seen map[int]struct{}) []wafv1alpha1.Finding {
	line = strings.TrimSpace(line)
	switch {
	case strings.HasPrefix(line, "SecRuleRemoveById "):
		return idFindings(line, pathScoped, seen)
	case strings.HasPrefix(line, "SecRuleRemoveByTag "):
		return []wafv1alpha1.Finding{{Points: int32(-Weights.TagExclusion), Reason: "removes tag " + strings.TrimPrefix(line, "SecRuleRemoveByTag ")}}
	case strings.HasPrefix(line, "SecRuleUpdateTargetByTag "):
		return []wafv1alpha1.Finding{{Points: int32(-cost(pathScoped, true)), Reason: "global exclusion " + strings.TrimPrefix(line, "SecRuleUpdateTargetByTag ")}}
	case strings.HasPrefix(line, "SecRuleUpdateTargetById "):
		return []wafv1alpha1.Finding{{Points: int32(-cost(pathScoped, false)), Reason: "excludes targets via " + strings.TrimPrefix(line, "SecRuleUpdateTargetById ")}}
	default:
		if strings.Contains(line, "ctl:ruleRemove") || strings.Contains(line, "ctl:'ruleRemove") {
			return ctlFindings(ctlValue(line), pathScoped, seen)
		}
	}
	return nil
}

func cost(pathScoped, tagWide bool) int {
	if pathScoped {
		return Weights.PathExclusion
	}
	if tagWide {
		return Weights.TagExclusion
	}
	return Weights.IDExclusion
}

func idFindings(line string, pathScoped bool, seen map[int]struct{}) []wafv1alpha1.Finding {
	var out []wafv1alpha1.Finding
	for _, id := range intsIn(line) {
		points := removalPoints(id, seen)
		if pathScoped {
			if points == 0 {
				continue
			}
			points = Weights.PathExclusion
		}
		if points == 0 {
			continue
		}
		id32 := int32(id)
		out = append(out, wafv1alpha1.Finding{Points: int32(-points), Reason: removalReason(id), RuleID: &id32})
	}
	return out
}

func actionFindings(action *seclangv1alpha1.SecAction, pathScoped bool, seen map[int]struct{}) []wafv1alpha1.Finding {
	if action.Spec.Actions == nil {
		return nil
	}
	return ctlList(action.Spec.Actions.NonDisruptive, pathScoped, seen)
}

func ruleFindings(rule *seclangv1alpha1.SecRule, seen map[int]struct{}) []wafv1alpha1.Finding {
	path := false
	var ctls []seclangv1alpha1.NonDisruptiveAction
	for _, link := range rule.Spec.Chain {
		for _, target := range link.Targets {
			if target.Name == seclangv1alpha1.REQUEST_FILENAME || target.Name == seclangv1alpha1.REQUEST_URI {
				path = true
			}
		}
		if link.Actions != nil {
			ctls = append(ctls, link.Actions.NonDisruptive...)
		}
	}
	return ctlList(ctls, path, seen)
}

func ctlList(actions []seclangv1alpha1.NonDisruptiveAction, pathScoped bool, seen map[int]struct{}) []wafv1alpha1.Finding {
	var out []wafv1alpha1.Finding
	for _, action := range actions {
		if action.Type != seclangv1alpha1.Ctl || !strings.HasPrefix(action.Value, "ruleRemove") {
			continue
		}
		out = append(out, ctlFindings(action.Value, pathScoped, seen)...)
	}
	return out
}

func ctlFindings(value string, pathScoped bool, seen map[int]struct{}) []wafv1alpha1.Finding {
	prefix, rest, _ := strings.Cut(value, "=")
	switch prefix {
	case "ruleRemoveById":
		return idFindings(rest, pathScoped, seen)
	case "ruleRemoveByTag":
		return []wafv1alpha1.Finding{{Points: int32(-cost(pathScoped, true)), Reason: "removes tag " + rest}}
	case "ruleRemoveTargetByTag", "ruleRemoveTargetByMsg":
		reason := "global exclusion " + rest
		if pathScoped {
			reason = "path-scoped exclusion " + rest
		}
		return []wafv1alpha1.Finding{{Points: int32(-cost(pathScoped, true)), Reason: reason}}
	case "ruleRemoveTargetById":
		reason := "excludes targets on " + rest
		if pathScoped {
			reason = "path-scoped exclusion " + rest
		}
		return []wafv1alpha1.Finding{{Points: int32(-cost(pathScoped, false)), Reason: reason}}
	default:
		return nil
	}
}

func ctlValue(line string) string {
	i := strings.Index(line, "ctl:")
	if i < 0 {
		return ""
	}
	rest := line[i+4:]
	rest = strings.Trim(rest, "'\"")
	if cut, _, ok := strings.Cut(rest, ","); ok {
		return strings.Trim(cut, "'\"")
	}
	return strings.Trim(rest, "'\"")
}

func intsIn(s string) []int {
	var out []int
	n := 0
	digits := false
	flush := func() {
		if digits && n > 0 {
			out = append(out, n)
		}
		n = 0
		digits = false
	}
	for _, c := range s {
		if c >= '0' && c <= '9' {
			digits = true
			n = n*10 + int(c-'0')
			continue
		}
		flush()
	}
	flush()
	return out
}

type ruleMeta struct {
	paranoia int
	severity string
}

var (
	crsOnce sync.Once
	crsByID map[int]ruleMeta
)

func crsMeta(id int) (int, string, bool) {
	crsOnce.Do(loadCRS)
	meta, ok := crsByID[id]
	if !ok {
		return 0, "", false
	}
	return meta.paranoia, meta.severity, true
}

func loadCRS() {
	crsByID = map[int]ruleMeta{}
	_ = fs.WalkDir(crs4.FS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".conf") {
			return nil
		}
		body, err := fs.ReadFile(crs4.FS, path)
		if err != nil {
			return nil
		}
		indexRuleFile(string(body))
		return nil
	})
}

func indexRuleFile(text string) {
	for {
		i := strings.Index(text, "id:")
		if i < 0 {
			return
		}
		rest := text[i+3:]
		id, width := leadingInt(rest)
		if width == 0 {
			text = rest
			continue
		}
		window := rest[width:]
		if j := strings.Index(window, "id:"); j >= 0 {
			window = window[:j]
		}
		pl := 0
		if k := strings.Index(window, "paranoia-level/"); k >= 0 {
			n, w := leadingInt(window[k+len("paranoia-level/"):])
			if w > 0 {
				pl = n
			}
		}
		sev := ""
		if k := strings.Index(window, "severity:'"); k >= 0 {
			raw := window[k+len("severity:'"):]
			if end := strings.IndexByte(raw, '\''); end > 0 {
				sev = raw[:end]
			}
		}
		if id > 0 && pl >= 1 && pl <= 4 && sev != "" {
			crsByID[id] = ruleMeta{paranoia: pl, severity: sev}
		}
		text = rest[width:]
	}
}

func leadingInt(s string) (int, int) {
	n := 0
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		n = n*10 + int(s[i]-'0')
		i++
	}
	if i == 0 {
		return 0, 0
	}
	return n, i
}
