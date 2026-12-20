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

// Package score turns a WAFPolicy spec into a 0-100 quality score.
// Runtime signals (blocks per 1k requests, reported false positives) are out
// of scope. TODO: fold those in once the operator can see per-rule matches
// without an Envoy control-plane integration. See docs/shared-rules.md.
package score

import (
	"io/fs"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	crs4 "github.com/corazawaf/coraza-coreruleset/v4"
	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	"github.com/kubewaf-io/kubewaf/internal/compile"
	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

// Weights is the only table the score uses.
// The best config quality is paranoia 4, Blocking, Full, both bodies, and a baseline
// RuleSet: 45+15+10+8+7+15 = 100.
// Removal columns are CRITICAL, ERROR, WARNING, NOTICE.
// A lower paranoia level costs more, because those rules are the floor.
// An unknown CRS id costs UnknownRemoval.
// CatchAllTag is OWASP_CRS and paranoia-level/*. Every other tag, including
// attack-*, costs SpecificTag.
// An exclusion cost is the base times the scope factors, rounded half-up,
// with a minimum of 1. A looser path uses the larger factor.
// Replacing a CRS with a lower paranoia level costs ParanoiaDecrease once
// per overridden object. An override that does not lower paranoia costs nothing.
var Weights = struct {
	Paranoia               [5]int
	Blocking               int
	DetectionOnly          int
	Full                   int
	RequestOnly            int
	RequestBody            int
	ResponseBody           int
	Baseline               int
	UnknownRemoval         int
	CatchAllTag            int
	SpecificTag            int
	ParanoiaDecrease       int
	Removal                [5][4]int
	Target                 float64
	ExactPath              float64
	PrefixPath             float64
	RegexPath              float64
	Methods                float64
	DefaultInbound         int
	DefaultOutbound        int
	ThresholdNear          int
	ThresholdMid           int
	ThresholdFar           int
	ThresholdNearOver      int
	ThresholdMidOver       int
	SamplingDivisor        int
	RiskyMethod            int
	OmittedEntry           int
	OmittedCap             int
	RaisedLimit            int
	LowAnomalyScore        int
	SkipResponse           int
	MethodOverride         int
	EnforcementDisabled    int
	ControlRemoval         int
	ExampleMaxNumArgs      int
	ExampleArgNameLength   int
	ExampleArgLength       int
	ExampleTotalArgLength  int
	ExampleMaxFileSize     int
	ExampleCombinedFiles   int
	DefaultCritical        int
	DefaultError           int
	DefaultWarning         int
	DefaultNotice          int
	DefaultExtensions      []string
	DefaultHeadersBasic    []string
	DefaultHeadersExtended []string
}{
	Paranoia:         [5]int{0, 20, 30, 38, 45},
	Blocking:         15,
	DetectionOnly:    3,
	Full:             10,
	RequestOnly:      4,
	RequestBody:      8,
	ResponseBody:     7,
	Baseline:         15,
	UnknownRemoval:   3,
	CatchAllTag:      12,
	SpecificTag:      8,
	ParanoiaDecrease: 2,
	Removal: [5][4]int{
		{},
		{8, 7, 5, 4},
		{6, 5, 4, 3},
		{4, 3, 3, 2},
		{2, 2, 1, 1},
	},
	Target:                0.4,
	ExactPath:             0.5,
	PrefixPath:            0.6,
	RegexPath:             0.75,
	Methods:               0.8,
	DefaultInbound:        5,
	DefaultOutbound:       4,
	ThresholdNear:         2,
	ThresholdMid:          5,
	ThresholdFar:          10,
	ThresholdNearOver:     5,
	ThresholdMidOver:      15,
	SamplingDivisor:       10,
	RiskyMethod:           3,
	OmittedEntry:          1,
	OmittedCap:            5,
	RaisedLimit:           1,
	LowAnomalyScore:       2,
	SkipResponse:          5,
	MethodOverride:        3,
	EnforcementDisabled:   50,
	ControlRemoval:        40,
	ExampleMaxNumArgs:     255,
	ExampleArgNameLength:  100,
	ExampleArgLength:      400,
	ExampleTotalArgLength: 64000,
	ExampleMaxFileSize:    1048576,
	ExampleCombinedFiles:  1048576,
	DefaultCritical:       5,
	DefaultError:          4,
	DefaultWarning:        3,
	DefaultNotice:         2,
}

var wafpolicyScore = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "kubewaf_wafpolicy_score",
	Help: "Static WAF quality score for a WAFPolicy, from 0 to 100.",
}, []string{"namespace", "wafpolicy"})

func init() {
	ctrlmetrics.Registry.MustRegister(wafpolicyScore)
}

// Set records the gauge for one WAFPolicy.
func Set(namespace, name string, value int32) {
	wafpolicyScore.WithLabelValues(namespace, name).Set(float64(value))
}

// Delete drops the gauge when the WAFPolicy is deleted.
func Delete(namespace, name string) {
	wafpolicyScore.DeleteLabelValues(namespace, name)
}

// Included is one resolved RuleSet.
type Included struct {
	Kind      string
	Namespace string
	Name      string
	Labels    map[string]string
}

// Input is the static config quality. Rules and Actions are the resolved objects,
// including custom rules and ruleSetRefs.
type Input struct {
	Spec       wafv1alpha1.WAFPolicySpec
	Sets       []Included
	Rules      []seclangv1alpha1.SecRule
	Actions    []seclangv1alpha1.SecAction
	Exclusions []wafv1alpha1.Exclusion
	// CRS is the winning setup. Nil is paranoia 1 and the CRS defaults.
	// CRSWinner is "namespace/name". Overridden are CRS objects that winner
	// replaced. A decrease in paranoia costs Weights.ParanoiaDecrease per
	// overridden object. An override that does not lower paranoia costs nothing.
	CRS        *wafv1alpha1.CRSSpec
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

// Compute scores one WAFPolicy. The published value is clamped to 0-100.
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
	if in.CRS != nil && in.CRS.Paranoia != 0 {
		level = in.CRS.Paranoia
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
		findings = append(findings, requestBodyExceptionFindings(in.Spec.RequestBodyAccessExceptions)...)
	}
	if boolDefault(in.Spec.ResponseBodyAccess, false) {
		add(Weights.ResponseBody, "response body access", nil)
	}
	if baseline(in.Sets) {
		add(Weights.Baseline, "baseline RuleSet applied", nil)
	}
	findings = append(findings, tuningFindings(in.CRS)...)

	seen := map[int]struct{}{}
	for i := range in.Exclusions {
		findings = append(findings, exclusionFindings(&in.Exclusions[i], seen)...)
	}
	for i := range in.Actions {
		findings = append(findings, actionFindings(&in.Actions[i], scope{}, seen)...)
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

// scope is how narrowly an exclusion applies. An empty scope has factor 1.
type scope struct {
	targets bool
	path    string // exact, prefix, regex, or empty
	methods bool
}

func (s scope) factor() float64 {
	f := 1.0
	if s.targets {
		f *= Weights.Target
	}
	switch s.path {
	case "exact":
		f *= Weights.ExactPath
	case "prefix":
		f *= Weights.PrefixPath
	case "regex":
		f *= Weights.RegexPath
	}
	if s.methods {
		f *= Weights.Methods
	}
	return f
}

func scale(base int, s scope) int {
	if base <= 0 {
		return 0
	}
	n := int(math.Round(float64(base) * s.factor()))
	if n < 1 {
		return 1
	}
	return n
}

func formula(base int, s scope, points int) string {
	text := strconv.Itoa(base)
	if s.targets {
		text += " x target " + factorText(Weights.Target)
	}
	switch s.path {
	case "exact":
		text += " x exact path " + factorText(Weights.ExactPath)
	case "prefix":
		text += " x prefix path " + factorText(Weights.PrefixPath)
	case "regex":
		text += " x regex path " + factorText(Weights.RegexPath)
	}
	if s.methods {
		text += " x methods " + factorText(Weights.Methods)
	}
	return text + " = " + strconv.Itoa(points)
}

func factorText(v float64) string {
	return strconv.FormatFloat(v, 'f', -1, 64)
}

func requestBodyExceptionFindings(items []wafv1alpha1.RequestBodyAccessException) []wafv1alpha1.Finding {
	remaining := Weights.RequestBody
	var out []wafv1alpha1.Finding
	for i, item := range items {
		if remaining <= 0 {
			break
		}
		s := matchScope(&item.Match)
		uncapped := scale(Weights.RequestBody, s)
		points := uncapped
		if points > remaining {
			points = remaining
		}
		remaining -= points
		reason := "request body access exception " + strconv.Itoa(i) + " disables request body: " + formula(Weights.RequestBody, s, uncapped)
		if points != uncapped {
			reason += ", capped to " + strconv.Itoa(points)
		}
		out = append(out, wafv1alpha1.Finding{
			Points: int32(-points),
			Reason: reason,
		})
	}
	return out
}

func matchScope(match *wafv1alpha1.ExclusionMatch) scope {
	s := scope{}
	if match == nil {
		return s
	}
	s.path = loosestPath(match.Paths)
	s.methods = len(match.Methods) > 0
	return s
}

func exclusionFindings(obj *wafv1alpha1.Exclusion, seen map[int]struct{}) []wafv1alpha1.Finding {
	if obj.Spec.ExpiresAt != nil && !obj.Spec.ExpiresAt.After(time.Now()) {
		return nil
	}
	s := exclusionScope(obj.Spec)
	name := obj.Namespace + "/" + obj.Name
	var out []wafv1alpha1.Finding
	for _, id := range obj.Spec.Rules.IDs {
		out = append(out, idFinding("exclusion "+name+" ", int(id), s, seen)...)
	}
	for _, tag := range obj.Spec.Rules.Tags {
		out = append(out, tagFinding("exclusion "+name+" removes tag "+tag, tag, s)...)
	}
	return out
}

func exclusionScope(spec wafv1alpha1.ExclusionSpec) scope {
	s := matchScope(spec.Match)
	s.targets = len(spec.Targets) > 0
	return s
}

func loosestPath(paths []wafv1alpha1.ExclusionPath) string {
	best, kind := 0, ""
	for _, p := range paths {
		rank, name := pathRank(p)
		if rank > best {
			best, kind = rank, name
		}
	}
	return kind
}

func pathRank(p wafv1alpha1.ExclusionPath) (int, string) {
	switch {
	case p.Regex != "":
		return 3, "regex"
	case p.Prefix != "":
		return 2, "prefix"
	case p.Exact != "":
		return 1, "exact"
	default:
		return 0, ""
	}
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
		if s.Kind != wafv1alpha1.KindRuleSet {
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

func idsInLine(line string, update bool, s scope, seen map[int]struct{}) []wafv1alpha1.Finding {
	ids, err := compile.ParseRuleIDs(line, update)
	if err != nil {
		return nil
	}
	out := make([]wafv1alpha1.Finding, 0, len(ids))
	for _, id := range ids {
		out = append(out, idFinding("", id, s, seen)...)
	}
	return out
}

func idFinding(prefix string, id int, s scope, seen map[int]struct{}) []wafv1alpha1.Finding {
	if id <= 0 || id > math.MaxInt32 {
		return nil
	}
	id32 := int32(id)
	if compile.ProtectedRule(id) {
		return []wafv1alpha1.Finding{{
			Points: int32(-Weights.ControlRemoval),
			Reason: prefix + "removes a protected rule",
			RuleID: &id32,
		}}
	}
	base := removalPoints(id, seen)
	if base == 0 {
		return nil
	}
	points := scale(base, s)
	return []wafv1alpha1.Finding{{
		Points: int32(-points),
		Reason: prefix + removalReason(id) + ": " + formula(base, s, points),
		RuleID: &id32,
	}}
}

func tagFinding(lead, tag string, s scope) []wafv1alpha1.Finding {
	base := tagBase(tag)
	points := scale(base, s)
	return []wafv1alpha1.Finding{{
		Points: int32(-points),
		Reason: lead + ": " + formula(base, s, points),
	}}
}

func tagBase(tag string) int {
	if tag == "OWASP_CRS" || strings.HasPrefix(tag, "paranoia-level/") {
		return Weights.CatchAllTag
	}
	return Weights.SpecificTag
}

func actionFindings(action *seclangv1alpha1.SecAction, s scope, seen map[int]struct{}) []wafv1alpha1.Finding {
	if action.Spec.Actions == nil {
		return nil
	}
	out := enforcementFindings(action.Spec.Actions)
	return append(out, ctlList(action.Spec.Actions.NonDisruptive, s, seen)...)
}

func ruleFindings(rule *seclangv1alpha1.SecRule, seen map[int]struct{}) []wafv1alpha1.Finding {
	s := scope{path: rulePath(rule)}
	var ctls []seclangv1alpha1.NonDisruptiveAction
	var out []wafv1alpha1.Finding
	for _, link := range rule.Spec.Chain {
		if link.Actions == nil {
			continue
		}
		out = append(out, enforcementFindings(link.Actions)...)
		ctls = append(ctls, link.Actions.NonDisruptive...)
	}
	return append(out, ctlList(ctls, s, seen)...)
}

func enforcementFindings(actions *seclangv1alpha1.Actions) []wafv1alpha1.Finding {
	if actions == nil {
		return nil
	}
	var out []wafv1alpha1.Finding
	if actions.Disruptive != nil && actions.Disruptive.Type == seclangv1alpha1.Allow {
		out = append(out, wafv1alpha1.Finding{
			Points: int32(-Weights.EnforcementDisabled),
			Reason: "a rule changes enforcement",
		})
	}
	for _, n := range actions.NonDisruptive {
		if n.Type == seclangv1alpha1.Setvar && compile.ControlSetvar(n.Value) {
			out = append(out, wafv1alpha1.Finding{
				Points: int32(-Weights.EnforcementDisabled),
				Reason: "a rule changes enforcement",
			})
		}
	}
	return out
}

func rulePath(rule *seclangv1alpha1.SecRule) string {
	best, kind := 0, ""
	for _, link := range rule.Spec.Chain {
		if !pathTarget(link.Targets) {
			continue
		}
		rank, name := operatorPath(link.Operator.Name)
		if rank > best {
			best, kind = rank, name
		}
	}
	return kind
}

func pathTarget(targets []seclangv1alpha1.Target) bool {
	for _, target := range targets {
		if target.Name == seclangv1alpha1.REQUEST_FILENAME || target.Name == seclangv1alpha1.REQUEST_URI {
			return true
		}
	}
	return false
}

func operatorPath(name seclangv1alpha1.OperatorName) (int, string) {
	switch name {
	case seclangv1alpha1.Streq, seclangv1alpha1.StrEq, seclangv1alpha1.Eq:
		return 1, "exact"
	case seclangv1alpha1.BeginsWith:
		return 2, "prefix"
	case seclangv1alpha1.Rx, seclangv1alpha1.RxGlobal:
		return 3, "regex"
	default:
		return 0, ""
	}
}

func ctlList(actions []seclangv1alpha1.NonDisruptiveAction, s scope, seen map[int]struct{}) []wafv1alpha1.Finding {
	var out []wafv1alpha1.Finding
	for _, action := range actions {
		if action.Type != seclangv1alpha1.Ctl {
			continue
		}
		lower := strings.ToLower(strings.TrimSpace(action.Value))
		if strings.HasPrefix(lower, "ruleengine=") || strings.HasPrefix(lower, "requestbodyprocessor=") ||
			strings.HasPrefix(lower, "ruleremovebymsg=") || strings.HasPrefix(lower, "ruleremovetargetbymsg=") ||
			(strings.HasPrefix(lower, "requestbodyaccess=") && strings.HasSuffix(strings.TrimSpace(lower), "=off")) {
			out = append(out, wafv1alpha1.Finding{
				Points: int32(-Weights.EnforcementDisabled),
				Reason: "a rule changes enforcement",
			})
			continue
		}
		if !strings.HasPrefix(lower, "ruleremove") {
			continue
		}
		out = append(out, ctlFindings(action.Value, s, seen)...)
	}
	return out
}

func ctlFindings(value string, s scope, seen map[int]struct{}) []wafv1alpha1.Finding {
	prefix, rest, _ := strings.Cut(value, "=")
	switch prefix {
	case "ruleRemoveById":
		return idsInLine(rest, false, s, seen)
	case "ruleRemoveByTag":
		tag := strings.TrimSpace(rest)
		if compile.ProtectedTag(tag) {
			return []wafv1alpha1.Finding{{
				Points: int32(-Weights.EnforcementDisabled),
				Reason: "removes a protected rule",
			}}
		}
		return tagFinding("removes tag "+tag, tag, s)
	case "ruleRemoveTargetByTag", "ruleRemoveTargetByMsg":
		s.targets = true
		tag, _, _ := strings.Cut(rest, ";")
		tag = strings.TrimSpace(tag)
		if compile.ProtectedTag(tag) {
			return []wafv1alpha1.Finding{{
				Points: int32(-Weights.EnforcementDisabled),
				Reason: "removes a protected rule",
			}}
		}
		return tagFinding("removes tag "+tag, tag, s)
	case "ruleRemoveTargetById":
		s.targets = true
		return idsInLine(rest, false, s, seen)
	default:
		return nil
	}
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
