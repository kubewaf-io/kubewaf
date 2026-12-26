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
	"strings"
	"testing"

	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
)

func TestAuditDirectives(t *testing.T) {
	off, err := AuditDirectives("", "")
	if err != nil || off != nil {
		t.Fatalf("unset: %v %v", off, err)
	}
	off, err = AuditDirectives("Off", "AHZ")
	if err != nil || off != nil {
		t.Fatalf("off: %v %v", off, err)
	}
	rel, err := AuditDirectives("RelevantOnly", "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(rel, "\n") != "SecAuditEngine RelevantOnly\nSecAuditLogType envoy" {
		t.Fatalf("relevant %v", rel)
	}
	on, err := AuditDirectives("On", "AHKZ")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(on, "\n") != "SecAuditEngine On\nSecAuditLogType envoy\nSecAuditLogParts AHKZ" {
		t.Fatalf("on %v", on)
	}
	if _, err := AuditDirectives("Maybe", ""); err == nil {
		t.Fatal("unknown engine was accepted")
	}
	for _, parts := range []string{"B", "C", "D", "E", "F", "G", "I", "J", "AHZB", "XYZ", "ahz", "A H"} {
		if _, err := AuditDirectives("On", parts); err == nil {
			t.Fatalf("parts %q were accepted", parts)
		}
	}
}

func TestBuildWAFPolicyAuditAndMetrics(t *testing.T) {
	bundle, err := BuildWAFPolicy(WAFPolicyInput{
		Namespace: "default", Name: "edge",
		Spec: wafv1alpha1.WAFPolicySpec{
			Logging: &wafv1alpha1.LoggingSpec{
				Audit: &wafv1alpha1.AuditSpec{Engine: "RelevantOnly", Parts: "AHZ"},
			},
			Metrics: &wafv1alpha1.MetricsSpec{RuleMatches: true, MatchedRulesMetadata: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if bundle.AuditEngine != "RelevantOnly" || bundle.AuditParts != "AHZ" {
		t.Fatalf("audit %+v", bundle)
	}
	if !bundle.RuleMatches || !bundle.MatchedRulesMetadata {
		t.Fatalf("metrics %+v", bundle)
	}
	if strings.Contains(bundle.Before, "SecAudit") || strings.Contains(bundle.After, "SecAudit") {
		t.Fatalf("audit leaked into the bundle text\n%s\n%s", bundle.Before, bundle.After)
	}
	plain, err := BuildWAFPolicy(WAFPolicyInput{
		Namespace: "default", Name: "edge",
		Spec: wafv1alpha1.WAFPolicySpec{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if plain.AuditEngine != "" || plain.AuditParts != "" || plain.RuleMatches || plain.MatchedRulesMetadata {
		t.Fatalf("defaults %+v", plain)
	}
	if _, err := BuildWAFPolicy(WAFPolicyInput{
		Namespace: "default", Name: "edge",
		Spec: wafv1alpha1.WAFPolicySpec{
			Logging: &wafv1alpha1.LoggingSpec{Audit: &wafv1alpha1.AuditSpec{Engine: "On", Parts: "ABIJDEFHZ"}},
		},
	}); err == nil {
		t.Fatal("sensitive parts were compiled")
	}
}

func TestValidateWAFPolicyAudit(t *testing.T) {
	ok := wafv1alpha1.WAFPolicySpec{
		Logging: &wafv1alpha1.LoggingSpec{Audit: &wafv1alpha1.AuditSpec{Engine: "On", Parts: "AHKZ"}},
	}
	if err := ValidateWAFPolicySpec(&ok); err != nil {
		t.Fatal(err)
	}
	badEngine := wafv1alpha1.WAFPolicySpec{
		Logging: &wafv1alpha1.LoggingSpec{Audit: &wafv1alpha1.AuditSpec{Engine: "Always"}},
	}
	if err := ValidateWAFPolicySpec(&badEngine); err == nil {
		t.Fatal("bad engine was accepted")
	}
	for _, parts := range []string{"B", "CDEF", "I", "J", "Q"} {
		spec := wafv1alpha1.WAFPolicySpec{
			Logging: &wafv1alpha1.LoggingSpec{Audit: &wafv1alpha1.AuditSpec{Engine: "RelevantOnly", Parts: parts}},
		}
		if err := ValidateWAFPolicySpec(&spec); err == nil {
			t.Fatalf("parts %q were accepted", parts)
		}
	}
}
