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

package score

import (
	"strings"
	"testing"

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestCRSMeta(t *testing.T) {
	pl, sev, ok := crsMeta(920273)
	if !ok || pl != 4 || sev != "CRITICAL" {
		t.Fatalf("920273 pl=%d sev=%s ok=%v", pl, sev, ok)
	}
	pl, sev, ok = crsMeta(921230)
	if !ok || pl != 3 || sev != "CRITICAL" {
		t.Fatalf("921230 pl=%d sev=%s ok=%v", pl, sev, ok)
	}
	pl, sev, ok = crsMeta(942432)
	if !ok || pl != 4 || sev != "WARNING" {
		t.Fatalf("942432 pl=%d sev=%s ok=%v", pl, sev, ok)
	}
}

func TestPerfectPosture(t *testing.T) {
	req, resp := true, true
	got := Compute(Input{
		Spec: wafv1alpha1.WAFPolicySpec{
			Mode: "Blocking", Inspection: "Full",
			RequestBodyAccess: &req, ResponseBodyAccess: &resp,
		},
		CRS:  &wafv1alpha1.CRSSpec{Paranoia: 4},
		Sets: []Included{{Kind: wafv1alpha1.KindRuleSet, Name: "baseline"}},
	})
	// 45+15+10+8+7+15 = 100
	if got.Value != 100 || got.Grade != "A" {
		t.Fatalf("%d %s %+v", got.Value, got.Grade, got.Findings)
	}
}

func TestImmichPosture(t *testing.T) {
	req, resp := true, true
	got := Compute(Input{
		Spec: wafv1alpha1.WAFPolicySpec{
			Mode: "Blocking", Inspection: "Full",
			RequestBodyAccess: &req, ResponseBodyAccess: &resp,
		},
		CRS:  &wafv1alpha1.CRSSpec{Paranoia: 4},
		Sets: []Included{{Kind: wafv1alpha1.KindRuleSet, Namespace: "waf-system", Name: "baseline", Labels: map[string]string{"kubewaf.io/tier": "baseline"}}},
		Exclusions: []wafv1alpha1.Exclusion{
			tagExclusion("waf-system", "session-a-cookie", []string{"attack-sqli"}, []string{"REQUEST_COOKIES:Session-A"}, nil),
			tagExclusion("buttah-cloud-prod", "args-c", []string{"OWASP_CRS"}, []string{"ARGS:c"}, nil),
			tagExclusion("buttah-cloud-prod", "oidc-callback-url", []string{"OWASP_CRS"}, []string{"ARGS:json.url"}, exactPath("/api/oauth/callback")),
			tagExclusion("buttah-cloud-prod", "oidc-iss", []string{"attack-rfi"}, []string{"ARGS:iss"}, exactPath("/api/oauth/callback")),
			tagExclusion("buttah-cloud-prod", "oidc-code", []string{"attack-sqli"}, []string{"ARGS:code"}, exactPath("/api/oauth/callback")),
			idExclusion("range-921230", 921230),
			idExclusion("sqli-chars-942432", 942432),
			idExclusion("strict-chars-920273", 920273),
			idExclusion("rfi-931130", 931130),
		},
	})
	// 100 - 3 - 5 - 2 - 2 - 2 - 4 - 1 - 2 - 6 = 73
	if got.Value != 73 || got.Grade != "C" {
		t.Fatalf("score %d %s\n%+v", got.Value, got.Grade, got.Findings)
	}
	want := []string{
		"exclusion waf-system/session-a-cookie removes tag attack-sqli: 8 x target 0.4 = 3",
		"exclusion buttah-cloud-prod/args-c removes tag OWASP_CRS: 12 x target 0.4 = 5",
		"exclusion buttah-cloud-prod/oidc-callback-url removes tag OWASP_CRS: 12 x target 0.4 x exact path 0.5 = 2",
		"exclusion buttah-cloud-prod/oidc-iss removes tag attack-rfi: 8 x target 0.4 x exact path 0.5 = 2",
		"exclusion buttah-cloud-prod/oidc-code removes tag attack-sqli: 8 x target 0.4 x exact path 0.5 = 2",
		"exclusion buttah-cloud-prod/range-921230 removes 921230 (PL3 critical): 4 = 4",
		"exclusion buttah-cloud-prod/sqli-chars-942432 removes 942432 (PL4 warning): 1 = 1",
		"exclusion buttah-cloud-prod/strict-chars-920273 removes 920273 (PL4 critical): 2 = 2",
		"exclusion buttah-cloud-prod/rfi-931130 removes 931130 (PL2 critical): 6 = 6",
	}
	for _, reason := range want {
		if !hasReason(got, reason) {
			t.Fatalf("missing %s\n%+v", reason, got.Findings)
		}
	}
	if !hasFinding(got, -4, 921230) || !hasFinding(got, -1, 942432) || !hasFinding(got, -6, 931130) {
		t.Fatalf("rule ids %+v", got.Findings)
	}
}

func TestRangeRemovalAndTargetDigits(t *testing.T) {
	action := seclangv1alpha1.SecAction{Spec: seclangv1alpha1.SecActionSpec{
		Metadata: seclangv1alpha1.Metadata{ID: 1, Phase: 1},
		Actions: &seclangv1alpha1.Actions{NonDisruptive: []seclangv1alpha1.NonDisruptiveAction{
			{Type: seclangv1alpha1.Ctl, Value: "ruleRemoveById=920000-920002"},
			{Type: seclangv1alpha1.Ctl, Value: "ruleRemoveTargetById=941100;!ARGS:param2"},
		}},
	}}
	got := Compute(Input{Actions: []seclangv1alpha1.SecAction{action}})
	ids := map[int32]bool{}
	for _, f := range got.Findings {
		if f.RuleID != nil {
			ids[*f.RuleID] = true
		}
	}
	for _, id := range []int32{920000, 920001, 920002, 941100} {
		if !ids[id] {
			t.Fatalf("missing %d in %+v", id, got.Findings)
		}
	}
	if ids[2] {
		t.Fatalf("digit inside the target was scored: %+v", got.Findings)
	}
}

func TestEnforcementAndProtectedRemoval(t *testing.T) {
	req, resp := true, true
	action := seclangv1alpha1.SecAction{Spec: seclangv1alpha1.SecActionSpec{
		Metadata: seclangv1alpha1.Metadata{ID: 1, Phase: 1},
		Actions: &seclangv1alpha1.Actions{NonDisruptive: []seclangv1alpha1.NonDisruptiveAction{
			{Type: seclangv1alpha1.Ctl, Value: "ruleEngine=Off"},
			{Type: seclangv1alpha1.Ctl, Value: "ruleRemoveById=949110"},
		}},
	}}
	got := Compute(Input{
		Spec: wafv1alpha1.WAFPolicySpec{
			Mode: "Blocking", Inspection: "Full",
			RequestBodyAccess: &req, ResponseBodyAccess: &resp,
		},
		CRS:     &wafv1alpha1.CRSSpec{Paranoia: 4},
		Sets:    []Included{{Kind: wafv1alpha1.KindRuleSet, Name: "baseline"}},
		Actions: []seclangv1alpha1.SecAction{action},
	})
	var enforcement, control bool
	for _, f := range got.Findings {
		if strings.Contains(f.Reason, "enforcement") {
			enforcement = true
		}
		if strings.Contains(f.Reason, "protected") {
			control = true
		}
	}
	if !enforcement || !control || got.Grade == "A" || got.Grade == "B" || got.Value >= 60 {
		t.Fatalf("%d %s %+v", got.Value, got.Grade, got.Findings)
	}
}

func TestDelegatedBypassFailsTheGrade(t *testing.T) {
	req, resp := true, true
	base := Input{
		Spec: wafv1alpha1.WAFPolicySpec{
			Mode: "Blocking", Inspection: "Full",
			RequestBodyAccess: &req, ResponseBodyAccess: &resp,
		},
		CRS:  &wafv1alpha1.CRSSpec{Paranoia: 4},
		Sets: []Included{{Kind: wafv1alpha1.KindRuleSet, Name: "baseline"}},
	}
	cases := []seclangv1alpha1.SecAction{
		{Spec: seclangv1alpha1.SecActionSpec{Metadata: seclangv1alpha1.Metadata{ID: 1, Phase: 1}, Actions: &seclangv1alpha1.Actions{
			NonDisruptive: []seclangv1alpha1.NonDisruptiveAction{{Type: seclangv1alpha1.Ctl, Value: "ruleRemoveByTag=anomaly-evaluation"}},
		}}},
		{Spec: seclangv1alpha1.SecActionSpec{Metadata: seclangv1alpha1.Metadata{ID: 1, Phase: 1}, Actions: &seclangv1alpha1.Actions{
			NonDisruptive: []seclangv1alpha1.NonDisruptiveAction{{Type: seclangv1alpha1.Setvar, Value: "tx.inbound_anomaly_score_threshold=100000"}},
		}}},
		{Spec: seclangv1alpha1.SecActionSpec{Metadata: seclangv1alpha1.Metadata{ID: 1, Phase: 1}, Actions: &seclangv1alpha1.Actions{
			Disruptive: &seclangv1alpha1.DisruptiveAction{Type: seclangv1alpha1.Allow},
		}}},
	}
	for _, action := range cases {
		in := base
		in.Actions = []seclangv1alpha1.SecAction{action}
		got := Compute(in)
		if got.Grade == "A" || got.Grade == "B" || got.Value >= 60 {
			t.Fatalf("%d %s %+v", got.Value, got.Grade, got.Findings)
		}
	}
}

func TestRequestBodyAccessExceptions(t *testing.T) {
	req := true
	got := Compute(Input{Spec: wafv1alpha1.WAFPolicySpec{
		RequestBodyAccess: &req,
		RequestBodyAccessExceptions: []wafv1alpha1.RequestBodyAccessException{{
			Reason: "Immich Android uploads exceed the Envoy buffer",
			Match: wafv1alpha1.ExclusionMatch{
				Paths:   []wafv1alpha1.ExclusionPath{{Exact: "/api/assets"}},
				Methods: []string{"POST"},
			},
		}},
	}})
	// empty policy is 47. exact path + POST is 8 x 0.5 x 0.8 = 3.2, half-up to 3.
	if got.Value != 44 {
		t.Fatalf("%d %+v", got.Value, got.Findings)
	}
	if !hasReason(got, "request body access exception 0 disables request body: 8 x exact path 0.5 x methods 0.8 = 3") {
		t.Fatalf("%+v", got.Findings)
	}

	prefix := Compute(Input{Spec: wafv1alpha1.WAFPolicySpec{
		RequestBodyAccess: &req,
		RequestBodyAccessExceptions: []wafv1alpha1.RequestBodyAccessException{
			{Reason: "one", Match: wafv1alpha1.ExclusionMatch{Paths: []wafv1alpha1.ExclusionPath{{Prefix: "/upload"}}}},
			{Reason: "two", Match: wafv1alpha1.ExclusionMatch{Paths: []wafv1alpha1.ExclusionPath{{Prefix: "/files"}}}},
		},
	}})
	// 8 x 0.6 = 4.8, half-up to 5. Two prefixes would be 10, capped at the request body weight 8.
	if !hasReason(prefix, "request body access exception 0 disables request body: 8 x prefix path 0.6 = 5") {
		t.Fatalf("%+v", prefix.Findings)
	}
	if !hasReason(prefix, "request body access exception 1 disables request body: 8 x prefix path 0.6 = 5, capped to 3") {
		t.Fatalf("%+v", prefix.Findings)
	}
	if prefix.Value != 47-8 {
		t.Fatalf("cap %d %+v", prefix.Value, prefix.Findings)
	}

	off := false
	skipped := Compute(Input{Spec: wafv1alpha1.WAFPolicySpec{
		RequestBodyAccess: &off,
		RequestBodyAccessExceptions: []wafv1alpha1.RequestBodyAccessException{{
			Reason: "uploads",
			Match:  wafv1alpha1.ExclusionMatch{Paths: []wafv1alpha1.ExclusionPath{{Exact: "/api/assets"}}},
		}},
	}})
	if skipped.Value != 39 {
		t.Fatalf("body off %d %+v", skipped.Value, skipped.Findings)
	}
	for _, f := range skipped.Findings {
		if strings.Contains(f.Reason, "request body access exception") {
			t.Fatalf("no-op exception was scored %+v", skipped.Findings)
		}
	}
}

func TestDefaultsAndClamp(t *testing.T) {
	got := Compute(Input{Spec: wafv1alpha1.WAFPolicySpec{}})
	// paranoia 1, Blocking, RequestOnly, request body. 20+15+4+8 = 47
	if got.Value != 47 || got.Grade != "D" {
		t.Fatalf("%d %s %+v", got.Value, got.Grade, got.Findings)
	}
}

func TestScopeFactors(t *testing.T) {
	loose := Compute(Input{Spec: wafv1alpha1.WAFPolicySpec{}, Exclusions: []wafv1alpha1.Exclusion{
		tagExclusion("ns", "both-paths", []string{"attack-sqli"}, []string{"ARGS:c"}, &wafv1alpha1.ExclusionMatch{Paths: []wafv1alpha1.ExclusionPath{
			{Exact: "/exact"}, {Regex: ".*"},
		}}),
	}})
	if !hasReason(loose, "exclusion ns/both-paths removes tag attack-sqli: 8 x target 0.4 x regex path 0.75 = 2") {
		t.Fatalf("%+v", loose.Findings)
	}
	methods := Compute(Input{Spec: wafv1alpha1.WAFPolicySpec{}, Exclusions: []wafv1alpha1.Exclusion{
		tagExclusion("ns", "methods", []string{"attack-sqli"}, []string{"ARGS:c"}, &wafv1alpha1.ExclusionMatch{Methods: []string{"GET"}}),
	}})
	if !hasReason(methods, "exclusion ns/methods removes tag attack-sqli: 8 x target 0.4 x methods 0.8 = 3") {
		t.Fatalf("%+v", methods.Findings)
	}
	// 5 (PL1 warning) x exact 0.5 = 2.5, half-up to 3.
	half := Compute(Input{Spec: wafv1alpha1.WAFPolicySpec{}, Exclusions: []wafv1alpha1.Exclusion{
		{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "half"}, Spec: wafv1alpha1.ExclusionSpec{
			Reason: "test", Rules: wafv1alpha1.ExclusionRules{IDs: []int32{920350}},
			Match: exactPath("/only"),
		}},
	}})
	if !hasFinding(half, -3, 920350) {
		t.Fatalf("half-up %+v", half.Findings)
	}
	// 3 x 0.4 x 0.5 x 0.8 = 0.48 rounds to 0, then the minimum is 1.
	floor := Compute(Input{Spec: wafv1alpha1.WAFPolicySpec{}, Exclusions: []wafv1alpha1.Exclusion{
		{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "floor"}, Spec: wafv1alpha1.ExclusionSpec{
			Reason: "test", Rules: wafv1alpha1.ExclusionRules{IDs: []int32{800001}},
			Targets: []string{"ARGS:c"}, Match: &wafv1alpha1.ExclusionMatch{Paths: []wafv1alpha1.ExclusionPath{{Exact: "/a"}}, Methods: []string{"GET"}},
		}},
	}})
	if !hasFinding(floor, -1, 800001) {
		t.Fatalf("minimum %+v", floor.Findings)
	}
	ctl := Compute(Input{Spec: wafv1alpha1.WAFPolicySpec{}, Rules: []seclangv1alpha1.SecRule{pathRule()}})
	if !hasReason(ctl, "removes a protected rule") {
		t.Fatalf("ctl %+v", ctl.Findings)
	}
}

func TestCRSTuningFindings(t *testing.T) {
	inbound, outbound, sampling := int32(12), int32(4), int32(80)
	critical, maxArgs := int32(3), int32(256)
	skip, override := true, true
	got := Compute(Input{CRS: &wafv1alpha1.CRSSpec{
		InboundAnomalyThreshold:      &inbound,
		OutboundAnomalyThreshold:     &outbound,
		SamplingPercentage:           &sampling,
		AllowedMethods:               []string{"GET", "TRACE", "CONNECT", "PUT"},
		RestrictedExtensions:         []string{"bak"},
		AnomalyScores:                &wafv1alpha1.AnomalyScores{Critical: &critical},
		ArgLimits:                    &wafv1alpha1.ArgLimits{MaxNumArgs: &maxArgs},
		SkipResponseAnalysis:         &skip,
		AllowMethodOverrideParameter: &override,
		EarlyBlocking:                &skip,
		ValidateUTF8Encoding:         boolPtr(false),
	}})
	// inbound 12 is 7 over the default 5, so the middle band. outbound 4 is the default.
	if pointsFor(got, "inbound anomaly threshold 12") != int32(-Weights.ThresholdMid) {
		t.Fatalf("inbound %+v", got.Findings)
	}
	if hasReason(got, "outbound anomaly threshold 4") {
		t.Fatalf("default outbound was charged %+v", got.Findings)
	}
	if pointsFor(got, "sampling percentage 80") != -2 {
		t.Fatalf("sampling %+v", got.Findings)
	}
	if pointsFor(got, "allowed method TRACE") != int32(-Weights.RiskyMethod) || pointsFor(got, "allowed method PUT") != 0 {
		t.Fatalf("methods %+v", got.Findings)
	}
	if pointsFor(got, "restricted extensions omits 5 CRS defaults") != int32(-Weights.OmittedCap) {
		t.Fatalf("extensions %+v", got.Findings)
	}
	if pointsFor(got, "critical anomaly score 3") != int32(-Weights.LowAnomalyScore) {
		t.Fatalf("score %+v", got.Findings)
	}
	if pointsFor(got, "maxNumArgs above 255") != int32(-Weights.RaisedLimit) {
		t.Fatalf("args %+v", got.Findings)
	}
	if pointsFor(got, "skip response analysis") != int32(-Weights.SkipResponse) {
		t.Fatalf("skip %+v", got.Findings)
	}
	if hasReason(got, "early blocking") || stringsContainsFinding(got, "utf8") || stringsContainsFinding(got, "validate") {
		t.Fatalf("stricter or default bool was charged %+v", got.Findings)
	}
}

func boolPtr(v bool) *bool { return &v }

func stringsContainsFinding(got Result, part string) bool {
	for _, f := range got.Findings {
		if stringsContains(f.Reason, part) {
			return true
		}
	}
	return false
}

func stringsContains(s, part string) bool {
	return len(part) > 0 && len(s) >= len(part) && (s == part || len(s) > 0 && contains(s, part))
}

func contains(s, part string) bool {
	for i := 0; i+len(part) <= len(s); i++ {
		if s[i:i+len(part)] == part {
			return true
		}
	}
	return false
}

func TestCRSOverrideFindings(t *testing.T) {
	higher := Compute(Input{
		CRS:       &wafv1alpha1.CRSSpec{Paranoia: 4},
		CRSWinner: "buttah-cloud-prod/immich-crs",
		Overridden: []OverriddenCRS{{
			Namespace: "waf-system", Name: "baseline-crs", Paranoia: 2,
		}},
	})
	if !hasReason(higher, "CRSOverridden waf-system/baseline-crs by buttah-cloud-prod/immich-crs") {
		t.Fatalf("%+v", higher.Findings)
	}
	if hasReason(higher, "CRS paranoia decreased versus waf-system/baseline-crs") {
		t.Fatalf("raising paranoia was penalized: %+v", higher.Findings)
	}
	lower := Compute(Input{
		CRS:       &wafv1alpha1.CRSSpec{Paranoia: 2},
		CRSWinner: "app/low-crs",
		Overridden: []OverriddenCRS{{
			Namespace: "waf-system", Name: "baseline-crs", Paranoia: 4,
		}},
	})
	if pointsFor(lower, "CRS paranoia decreased versus waf-system/baseline-crs") != int32(-Weights.ParanoiaDecrease) {
		t.Fatalf("%+v", lower.Findings)
	}
	if pointsFor(lower, "CRSOverridden waf-system/baseline-crs by app/low-crs") != 0 || !hasReason(lower, "CRSOverridden waf-system/baseline-crs by app/low-crs") {
		t.Fatalf("%+v", lower.Findings)
	}
}

func hasReason(got Result, reason string) bool {
	for _, f := range got.Findings {
		if f.Reason == reason {
			return true
		}
	}
	return false
}

func tagExclusion(namespace, name string, tags, targets []string, match *wafv1alpha1.ExclusionMatch) wafv1alpha1.Exclusion {
	obj := wafv1alpha1.Exclusion{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}}
	obj.Spec.Reason = "test"
	obj.Spec.Rules.Tags = tags
	obj.Spec.Targets = targets
	obj.Spec.Match = match
	return obj
}

func idExclusion(name string, id int32) wafv1alpha1.Exclusion {
	obj := wafv1alpha1.Exclusion{ObjectMeta: metav1.ObjectMeta{Namespace: "buttah-cloud-prod", Name: name}}
	obj.Spec.Reason = "test"
	obj.Spec.Rules.IDs = []int32{id}
	return obj
}

func exactPath(path string) *wafv1alpha1.ExclusionMatch {
	return &wafv1alpha1.ExclusionMatch{Paths: []wafv1alpha1.ExclusionPath{{Exact: path}}}
}

func pathRule() seclangv1alpha1.SecRule {
	return seclangv1alpha1.SecRule{Spec: seclangv1alpha1.SecRuleSpec{
		Metadata: seclangv1alpha1.Metadata{ID: 910201, Phase: 1},
		Chain: []seclangv1alpha1.ChainLink{{
			Targets:  []seclangv1alpha1.Target{{Name: seclangv1alpha1.REQUEST_FILENAME}},
			Operator: seclangv1alpha1.Operator{Name: seclangv1alpha1.Streq, Value: "/api/oauth/callback"},
			Actions: &seclangv1alpha1.Actions{
				Disruptive:    &seclangv1alpha1.DisruptiveAction{Type: seclangv1alpha1.Pass},
				NonDisruptive: []seclangv1alpha1.NonDisruptiveAction{{Type: seclangv1alpha1.Ctl, Value: "ruleRemoveTargetByTag=OWASP_CRS;ARGS:json.url"}},
			},
		}},
	}}
}

func hasFinding(got Result, points int32, id int32) bool {
	for _, f := range got.Findings {
		if f.Points == points && f.RuleID != nil && *f.RuleID == id {
			return true
		}
	}
	return false
}

func pointsFor(got Result, reason string) int32 {
	for _, f := range got.Findings {
		if f.Reason == reason {
			return f.Points
		}
	}
	return 0
}
