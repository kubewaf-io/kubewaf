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
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// MountDir is the directory the platform mounts kubewaf-seclang on.
const MountDir = "/etc/kubewaf/seclang"

// ConfigMapName is the one ConfigMap kubeWAF writes in the proxy namespace.
const ConfigMapName = "kubewaf-seclang"

// IncludeInput is one Include plus ConfigMap content the caller already fetched.
// Content is ignored for virtual paths.
type IncludeInput struct {
	Include wafv1alpha1.Include
	Content string
}

// CrowdSecInput is one CrowdSecCollection whose SecLang the caller already translated.
type CrowdSecInput struct {
	Namespace string
	Name      string
	Order     int32
	Placement seclangv1alpha1.Placement
	Lines     []string
	IDs       []uint32
}

// DataInput is one data file body. Content is set when the caller resolved a ConfigMap.
type DataInput struct {
	File    wafv1alpha1.DataFile
	Content string
}

// Attachment is the slice of a WAFPolicy the compiler reads.
type Attachment struct {
	Namespace          string
	Name               string
	Engine             string
	Inspection         string
	RequestBodyAccess  *bool
	ResponseBodyAccess *bool
	ModuleName         string
	Logging            *wafv1alpha1.LoggingSpec
	Metrics            *wafv1alpha1.MetricsSpec
	DefaultActions     []wafv1alpha1.DefaultAction
	DataFiles          []wafv1alpha1.DataFile
	TargetRefs         []gatewayv1.LocalPolicyTargetReference
}

// Input is everything the compiler needs. It does not read the API server.
type Input struct {
	Policy   Attachment
	Rules    []seclangv1alpha1.SecRule
	Actions  []seclangv1alpha1.SecAction
	Includes []IncludeInput
	CrowdSec []CrowdSecInput
	Data     []DataInput
	// SummaryKind is the policy kind written into the block summary. Empty means WAFPolicy.
	SummaryKind string
	// Early is SecLang inserted immediately before Include @owasp_crs.
	// Matched Exclusions land here so a phase-1 ctl runs before CRS rules.
	Early []string
	// TrustSetup allows the compiler's own CRS setup action to set control variables.
	TrustSetup bool
	// Late is SecLang inserted after the pseudo-header exclusion.
	// WAFPolicy ruleSetRefs and unscoped exclusion lines land here.
	Late []string
}

// Bundle is the provider-neutral result.
// The Envoy Gateway provider turns it into filter directives. This package does not.
type Bundle struct {
	Namespace string
	Name      string
	// Hash is the hex sha256 of the file map. Marker is KUBEWAF plus the first 16 hex chars.
	Hash   string
	Marker string

	Engine             string
	RequestBodyAccess  bool
	ResponseBodyAccess bool
	// Inspection is REQUEST_ONLY or FULL.
	Inspection string
	ModuleName string
	// AuditEngine is Off, RelevantOnly, or On. Empty means Off.
	AuditEngine string
	AuditParts  string
	// RuleMatches and MatchedRulesMetadata are composer 0.18 filter flags.
	RuleMatches          bool
	MatchedRulesMetadata bool

	Before string
	After  string
	Files  map[string]string
}

type piece struct {
	order     int32
	name      string
	kind      string
	placement seclangv1alpha1.Placement
	text      string
	// lead is the embedded CRS rule include. It is emitted before every other
	// AfterCRS piece, including a custom rule with the same order.
	lead bool
}

// Build writes the before and after documents, data files, and the SecMarker hash.
// Include lines are sorted with rules by order, then name, then kind.
// The @owasp_crs include is placed before every other AfterCRS piece, so a
// custom rule cannot sort ahead of the CRS rules. @crs-setup.conf and the
// @owasp_crs glob are ordinary Include lines. There is no crs.bundle flag.
func Build(in Input) (Bundle, error) {
	if in.Policy.Namespace == "" || in.Policy.Name == "" {
		return Bundle{}, fmt.Errorf("policy namespace and name are required")
	}
	auditEngine, auditParts := auditFromLogging(in.Policy.Logging)
	if _, err := AuditDirectives(auditEngine, auditParts); err != nil {
		return Bundle{}, err
	}
	ruleMatches, matchedRules := metricsFromSpec(in.Policy.Metrics)
	b := Bundle{
		Namespace:            in.Policy.Namespace,
		Name:                 in.Policy.Name,
		Engine:               orString(in.Policy.Engine, "On"),
		RequestBodyAccess:    boolOr(in.Policy.RequestBodyAccess, true),
		ResponseBodyAccess:   boolOr(in.Policy.ResponseBodyAccess, false),
		Inspection:           inspectionToken(orString(in.Policy.Inspection, "RequestOnly")),
		ModuleName:           orString(in.Policy.ModuleName, "composer"),
		AuditEngine:          auditEngine,
		AuditParts:           auditParts,
		RuleMatches:          ruleMatches,
		MatchedRulesMetadata: matchedRules,
		Files:                map[string]string{},
	}
	if b.Inspection == "" {
		return Bundle{}, fmt.Errorf("inspection must be RequestOnly or Full")
	}
	switch b.Engine {
	case "On", modeDetectionOnly, "Off":
	default:
		return Bundle{}, fmt.Errorf("engine must be On, DetectionOnly, or Off")
	}

	dataPaths, err := dataFiles(&b, in)
	if err != nil {
		return Bundle{}, err
	}
	pieces, err := collectPieces(in, dataPaths)
	if err != nil {
		return Bundle{}, err
	}

	slices.SortStableFunc(pieces, func(a, c piece) int {
		if a.lead != c.lead {
			if a.lead {
				return -1
			}
			return 1
		}
		if a.order != c.order {
			return cmp.Compare(a.order, c.order)
		}
		if a.name != c.name {
			return cmp.Compare(a.name, c.name)
		}
		return cmp.Compare(a.kind, c.kind)
	})

	var before, after []string
	seenPhase := map[int]struct{}{}
	for _, d := range in.Policy.DefaultActions {
		if _, ok := seenPhase[d.Phase]; ok {
			return Bundle{}, fmt.Errorf("default action phase %d is repeated", d.Phase)
		}
		seenPhase[d.Phase] = struct{}{}
		if d.Phase < 1 || d.Phase > 5 {
			return Bundle{}, fmt.Errorf("default action phase %d is out of range", d.Phase)
		}
		if strings.TrimSpace(d.Actions) == "" || strings.ContainsAny(d.Actions, "\n\r\"") {
			return Bundle{}, fmt.Errorf("default action for phase %d must be a single raw action list", d.Phase)
		}
		if err := rejectDisallowed(d.Actions); err != nil {
			return Bundle{}, err
		}
		before = append(before, fmt.Sprintf("SecDefaultAction \"phase:%d,%s\"", d.Phase, d.Actions))
	}
	for _, p := range pieces {
		if p.placement == seclangv1alpha1.PlacementBeforeCRS {
			before = append(before, p.text)
		} else {
			after = append(after, p.text)
		}
	}
	if len(in.Early) > 0 {
		after = append(append([]string{}, in.Early...), after...)
	}
	// After the CRS rules exist, and before the caller's own exclusions.
	after = appendPseudoHeaderExclusion(after)
	for _, line := range in.Late {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if err := rejectDisallowed(line); err != nil {
			return Bundle{}, err
		}
		after = append(after, line)
	}
	before, after, err = appendLogging(before, after, in, b.Engine)
	if err != nil {
		return Bundle{}, err
	}

	b.Before = strings.Join(before, "\n")
	b.After = strings.Join(after, "\n")
	if err := CheckBundle(b); err != nil {
		return Bundle{}, err
	}
	sum := hashBundle(b)
	b.Hash = sum
	b.Marker = "KUBEWAF" + sum[:16]
	return b, nil
}

// CheckBundle runs the directive denylist over the compiled text and file bodies.
func CheckBundle(b Bundle) error {
	if err := rejectDisallowed(b.Before); err != nil {
		return err
	}
	if err := rejectDisallowed(b.After); err != nil {
		return err
	}
	for name, body := range b.Files {
		if err := rejectDisallowed(body); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

// CheckDirectives runs the denylist over the lines about to be written.
// The operator's own SecRuleEngine On or DetectionOnly line is not user content.
// The same text from a rule, action, or include is still rejected.
// Operator SecAudit* lines from spec.logging.audit are skipped the same way.
func CheckDirectives(b Bundle, lines []string) error {
	own := map[string]struct{}{}
	switch orEngine(b.Engine) {
	case "On", modeDetectionOnly:
		own["SecRuleEngine "+orEngine(b.Engine)] = struct{}{}
	}
	audit, err := AuditDirectives(b.AuditEngine, b.AuditParts)
	if err != nil {
		return err
	}
	for _, line := range audit {
		own[line] = struct{}{}
	}
	user := make([]string, 0, len(lines))
	for _, line := range lines {
		if _, skip := own[line]; skip {
			continue
		}
		user = append(user, line)
	}
	return CheckBundle(Bundle{After: strings.Join(user, "\n")})
}

const modeDetectionOnly = "DetectionOnly"

func orEngine(v string) string {
	if v == "" {
		return "On"
	}
	return v
}

func collectPieces(in Input, dataPaths map[string]string) ([]piece, error) {
	var pieces []piece
	for i := range in.Rules {
		rule := in.Rules[i]
		text, err := emitRule(&rule, dataPaths)
		if err != nil {
			return nil, fmt.Errorf("SecRule %s: %w", rule.Name, err)
		}
		pieces = append(pieces, piece{rule.Spec.Order, rule.Name, "rule", place(rule.Spec.Placement), text, false})
	}
	for i := range in.Actions {
		action := in.Actions[i]
		trusted := in.TrustSetup && action.Name == "crs-setup" && action.Spec.Metadata.ID == 900991
		text, err := emitAction(&action, trusted)
		if err != nil {
			return nil, fmt.Errorf("SecAction %s: %w", action.Name, err)
		}
		pieces = append(pieces, piece{action.Spec.Order, action.Name, "action", place(action.Spec.Placement), text, false})
	}
	for _, inc := range in.Includes {
		path, err := includePath(&inc.Include, "")
		if err != nil {
			return nil, fmt.Errorf("include %s: %w", inc.Include.Name, err)
		}
		text, err := includePiece(&inc, path)
		if err != nil {
			return nil, err
		}
		lead := inc.Include.Spec.VirtualPath == "@owasp_crs/*.conf"
		pieces = append(pieces, piece{inc.Include.Spec.Order, inc.Include.Name, "include", place(inc.Include.Spec.Placement), text, lead})
	}
	for _, cs := range in.CrowdSec {
		text := strings.Join(cs.Lines, "\n")
		if strings.TrimSpace(text) == "" {
			continue
		}
		if err := rejectDisallowed(text); err != nil {
			return nil, fmt.Errorf("CrowdSecCollection %s: %w", cs.Name, err)
		}
		pieces = append(pieces, piece{cs.Order, cs.Name, "crowdsec", place(cs.Placement), text, false})
	}
	return pieces, nil
}

func includePiece(inc *IncludeInput, path string) (string, error) {
	if inc.Include.Spec.ConfigMapRef != nil {
		if strings.TrimSpace(inc.Content) == "" {
			return "", fmt.Errorf("include %s: configMap content is not resolved", inc.Include.Name)
		}
		if !underMount(path) {
			return "", fmt.Errorf("include %s: path is outside the mount", inc.Include.Name)
		}
		if err := rejectDisallowed(inc.Content); err != nil {
			return "", err
		}
		if err := checkMarker(inc.Include.Spec.MarkerAfter); err != nil {
			return "", err
		}
		return withMarker(strings.TrimRight(inc.Content, "\n"), inc.Include.Spec.MarkerAfter), nil
	}
	if err := checkMarker(inc.Include.Spec.MarkerAfter); err != nil {
		return "", err
	}
	return withMarker("Include "+path, inc.Include.Spec.MarkerAfter), nil
}

func hashBundle(b Bundle) string {
	h := sha256.New()
	h.Write([]byte(b.Before))
	h.Write([]byte{0})
	h.Write([]byte(b.After))
	h.Write([]byte{0})
	h.Write([]byte(b.AuditEngine))
	h.Write([]byte{0})
	h.Write([]byte(b.AuditParts))
	h.Write([]byte{0})
	if b.RuleMatches {
		h.Write([]byte{1})
	} else {
		h.Write([]byte{0})
	}
	if b.MatchedRulesMetadata {
		h.Write([]byte{1})
	} else {
		h.Write([]byte{0})
	}
	keys := make([]string, 0, len(b.Files))
	for k := range b.Files {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		h.Write([]byte(k))
		h.Write([]byte{0})
		h.Write([]byte(b.Files[k]))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func dataFiles(b *Bundle, in Input) (map[string]string, error) {
	paths := map[string]string{}
	seen := map[string]struct{}{}
	files := in.Data
	if len(files) == 0 {
		for _, f := range in.Policy.DataFiles {
			files = append(files, DataInput{File: f, Content: f.Content})
		}
	}
	for _, d := range files {
		name := d.File.Name
		if name == "" {
			return nil, fmt.Errorf("data file name is empty")
		}
		if _, ok := seen[name]; ok {
			return nil, fmt.Errorf("duplicate data file %s", name)
		}
		seen[name] = struct{}{}
		content := d.Content
		if content == "" {
			content = d.File.Content
		}
		if content == "" {
			return nil, fmt.Errorf("data file %s content is not resolved", name)
		}
		if d.File.Content != "" && d.File.ConfigMapRef != nil {
			return nil, fmt.Errorf("data file %s sets content and configMapRef", name)
		}
		key := fmt.Sprintf("%s_%s_%s", b.Namespace, b.Name, name)
		b.Files[key] = content
		paths[name] = MountDir + "/" + key
	}
	return paths, nil
}

func fileKey(ns, name, which string) string {
	return fmt.Sprintf("%s_%s-%s.conf", ns, name, which)
}

func place(p seclangv1alpha1.Placement) seclangv1alpha1.Placement {
	if p == seclangv1alpha1.PlacementBeforeCRS {
		return p
	}
	return seclangv1alpha1.PlacementAfterCRS
}

func orString(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func boolOr(v *bool, def bool) bool {
	if v == nil {
		return def
	}
	return *v
}

func inspectionToken(v string) string {
	switch v {
	case "RequestOnly":
		return "REQUEST_ONLY"
	case "Full":
		return "FULL"
	default:
		return ""
	}
}

// BeforeKey and AfterKey are the ConfigMap keys for the two documents.
func BeforeKey(namespace, name string) string { return fileKey(namespace, name, "before") }
func AfterKey(namespace, name string) string  { return fileKey(namespace, name, "after") }
