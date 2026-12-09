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

func TestImmichPosture(t *testing.T) {
	req, resp := true, true
	got := Compute(Input{
		Spec: wafv1alpha1.ProtectionSpec{
			Mode: "Blocking", Inspection: "Full",
			RequestBodyAccess: &req, ResponseBodyAccess: &resp,
			CRS: &seclangv1alpha1.CRSSpec{Paranoia: 4},
		},
		Exclusions: []seclangv1alpha1.Exclusion{{
			ObjectMeta: metav1.ObjectMeta{Namespace: "waf-security", Name: "strict-chars"},
			Spec: seclangv1alpha1.ExclusionSpec{
				Reason: "global strict character rule",
				Rules:  seclangv1alpha1.ExclusionRules{IDs: []int32{920273}},
			},
		}},
		Sets: []Included{{Kind: seclangv1alpha1.KindRuleSet, Namespace: "waf-security", Name: "baseline", Labels: map[string]string{"kubewaf.io/tier": "baseline"}}},
		Actions: []seclangv1alpha1.SecAction{
			ctlAction(910101, "ruleRemoveTargetByTag=attack-sqli;REQUEST_COOKIES:Session-A"),
			ctlAction(910102, "ruleRemoveTargetByTag=OWASP_CRS;ARGS:c"),
			ctlAction(910103, "ruleRemoveById=921230"),
			ctlAction(910104, "ruleRemoveById=942432"),
			ctlAction(910202, "ruleRemoveTargetByTag=attack-rfi;ARGS:iss"),
		},
		Rules: []seclangv1alpha1.SecRule{pathRule()},
	})
	// 40+8+6+3+3+10 - 2 (920273) - 5 - 5 - 4 (921230) - 1 (942432) - 5 - 1 (path) = 47
	if got.Value != 47 || got.Grade != "D" {
		t.Fatalf("score %d %s\n%+v", got.Value, got.Grade, got.Findings)
	}
	if !hasFinding(got, -2, 920273) || !hasFinding(got, -4, 921230) || !hasFinding(got, -1, 942432) {
		t.Fatalf("removals %+v", got.Findings)
	}
	if pointsFor(got, "baseline RuleSet applied") != int32(Weights.Baseline) {
		t.Fatalf("baseline %+v", got.Findings)
	}
	if pointsFor(got, "path-scoped exclusion OWASP_CRS;ARGS:json.url") != int32(-Weights.PathExclusion) {
		t.Fatalf("path %+v", got.Findings)
	}
}

func TestDefaultsAndClamp(t *testing.T) {
	got := Compute(Input{Spec: wafv1alpha1.ProtectionSpec{}})
	// paranoia 1, Blocking, RequestOnly, request body. 10+8+2+3 = 23
	if got.Value != 23 || got.Grade != "F" {
		t.Fatalf("%d %s %+v", got.Value, got.Grade, got.Findings)
	}
	high := Compute(Input{Spec: wafv1alpha1.ProtectionSpec{Mode: "Blocking", Inspection: "Full", CRS: &seclangv1alpha1.CRSSpec{Paranoia: 4}}})
	if high.Value > 100 || high.Grade == "" {
		t.Fatal(high)
	}
}

func TestCRSOverrideFindings(t *testing.T) {
	higher := Compute(Input{
		Spec:      wafv1alpha1.ProtectionSpec{CRS: &seclangv1alpha1.CRSSpec{Paranoia: 4}},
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
		Spec:      wafv1alpha1.ProtectionSpec{CRS: &seclangv1alpha1.CRSSpec{Paranoia: 2}},
		CRSWinner: "spec.crs",
		Overridden: []OverriddenCRS{{
			Namespace: "waf-system", Name: "baseline-crs", Paranoia: 4,
		}},
	})
	if pointsFor(lower, "CRS paranoia decreased versus waf-system/baseline-crs") != int32(-Weights.ParanoiaDecrease) {
		t.Fatalf("%+v", lower.Findings)
	}
	if pointsFor(lower, "CRSOverridden waf-system/baseline-crs by spec.crs") != 0 || !hasReason(lower, "CRSOverridden waf-system/baseline-crs by spec.crs") {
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

func ctlAction(id int, value string) seclangv1alpha1.SecAction {
	return seclangv1alpha1.SecAction{Spec: seclangv1alpha1.SecActionSpec{
		Metadata: seclangv1alpha1.Metadata{ID: id, Phase: 1},
		Actions: &seclangv1alpha1.Actions{
			Disruptive:    &seclangv1alpha1.DisruptiveAction{Type: seclangv1alpha1.Pass},
			NonDisruptive: []seclangv1alpha1.NonDisruptiveAction{{Type: seclangv1alpha1.Ctl, Value: value}},
		},
	}}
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
