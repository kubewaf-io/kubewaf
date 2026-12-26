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

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestSelectorMustBeOneToken(t *testing.T) {
	for _, selector := range []string{"User-Agent\n", "name#tail", "a b", "name;id"} {
		rule := ruleWithTarget(seclangv1alpha1.Target{
			Name: seclangv1alpha1.REQUEST_HEADERS, Selector: selector,
		})
		if _, err := EmitRule(&rule); err == nil {
			t.Fatalf("selector %q was accepted", selector)
		}
	}
	rule := ruleWithTarget(seclangv1alpha1.Target{
		Name: seclangv1alpha1.REQUEST_HEADERS, Selector: "User-Agent",
	})
	got, err := EmitRule(&rule)
	if err != nil || !strings.Contains(got, "REQUEST_HEADERS:User-Agent") {
		t.Fatal(err, got)
	}
}

func TestCtlCannotChangeProtectedRulesOrEnforcement(t *testing.T) {
	for _, value := range []string{"ruleEngine=Off", "ruleRemoveById=949110", "ruleRemoveTargetById=980100;ARGS:x"} {
		rule := baseRule()
		rule.Spec.Chain[0].Actions = &seclangv1alpha1.Actions{NonDisruptive: []seclangv1alpha1.NonDisruptiveAction{{
			Type: seclangv1alpha1.Ctl, Value: value,
		}}}
		if _, err := EmitRule(&rule); err == nil {
			t.Fatalf("ctl %q was accepted", value)
		}
	}
}

func TestRemovalAllowList(t *testing.T) {
	if err := ParseRemovalLine("SecAction \"id:1,phase:1,pass,nolog\""); err == nil {
		t.Fatal("action line was accepted")
	}
	if err := ParseRemovalLine("SecRuleRemoveById 949110"); err == nil {
		t.Fatal("protected id was accepted")
	}
	if err := ParseRemovalLine("SecRuleRemoveById 920100"); err != nil {
		t.Fatal(err)
	}
}

func TestIncludePathStaysInTheMount(t *testing.T) {
	fsys := ruleFS{}
	if _, err := fsys.Open(MountDir + "/../../etc/passwd"); err == nil {
		t.Fatal("cleaned path left the mount")
	}
	if _, err := fsys.Open("/tmp/kubewaf/seclang/body"); err == nil {
		t.Fatal("path outside the mount was accepted")
	}
	if _, err := fsys.Open(MountDir + "/body.conf"); err != nil {
		t.Fatal(err)
	}
}

func TestJoinedIncludeBodyIsChecked(t *testing.T) {
	body := "SecRule ARGS \"@inspect\\\nFile /bin/echo\" \"id:100098,phase:2,deny,status:403,nolog\"\n"
	_, err := Build(Input{
		Policy: Attachment{Namespace: "default", Name: "edge"},
		Includes: []IncludeInput{{
			Include: wafv1alpha1.Include{ObjectMeta: metav1.ObjectMeta{Name: "extra"}, Spec: wafv1alpha1.IncludeSpec{
				ConfigMapRef: &wafv1alpha1.ConfigMapKeyRef{Name: "rules", Key: "extra.conf"},
			}},
			Content: body,
		}},
	})
	if err == nil {
		t.Fatal("split operator was accepted")
	}
	_, err = Build(Input{
		Policy: Attachment{Namespace: "default", Name: "edge"},
		Includes: []IncludeInput{{
			Include: wafv1alpha1.Include{ObjectMeta: metav1.ObjectMeta{Name: "extra"}, Spec: wafv1alpha1.IncludeSpec{
				ConfigMapRef: &wafv1alpha1.ConfigMapKeyRef{Name: "rules", Key: "extra.conf"},
			}},
			Content: "SecRuleEngine Off\n",
		}},
	})
	if err == nil {
		t.Fatal("engine change was accepted")
	}
}

func TestSecAuditDirectivesAreRejected(t *testing.T) {
	for _, body := range []string{
		"SecAuditEngine On\n",
		"SecAuditEngine RelevantOnly\n",
		"SecAuditLogType envoy\n",
		"SecAuditLog /tmp/audit.log\n",
		"SecAuditLogParts ABIJDEFHZ\n",
		"SecAuditLogStorageDir /tmp/audit\n",
		"SecAuditLogRelevantStatus \"^(?:5)\"\n",
		"SecAudit\\\nEngine On\n",
	} {
		_, err := Build(Input{
			Policy: Attachment{Namespace: "default", Name: "edge"},
			Includes: []IncludeInput{{
				Include: wafv1alpha1.Include{ObjectMeta: metav1.ObjectMeta{Name: "extra"}, Spec: wafv1alpha1.IncludeSpec{
					ConfigMapRef: &wafv1alpha1.ConfigMapKeyRef{Name: "rules", Key: "extra.conf"},
				}},
				Content: body,
			}},
		})
		if err == nil {
			t.Fatalf("audit directive was accepted: %q", body)
		}
	}
	if err := CheckDirectives(Bundle{Engine: "On", AuditEngine: "On", AuditParts: "AHZ"}, []string{
		"Include @coraza.conf",
		"SecRuleEngine On",
		"SecAuditEngine On",
		"SecAuditLogType envoy",
		"SecAuditLogParts AHZ",
	}); err != nil {
		t.Fatal(err)
	}
	if err := CheckDirectives(Bundle{Engine: "On"}, []string{
		"SecRuleEngine On",
		"SecAuditEngine On",
	}); err == nil {
		t.Fatal("tenant SecAuditEngine was accepted")
	}
}

func TestDelegatedControlActionsAreRejected(t *testing.T) {
	cases := []seclangv1alpha1.NonDisruptiveAction{
		{Type: seclangv1alpha1.Ctl, Value: "ruleRemoveByTag=anomaly-evaluation"},
		{Type: seclangv1alpha1.Ctl, Value: "ruleRemoveByTag=OWASP_CRS"},
		{Type: seclangv1alpha1.Ctl, Value: "requestBodyAccess=Off"},
		{Type: seclangv1alpha1.Ctl, Value: "requestBodyLimit=1048576"},
		{Type: seclangv1alpha1.Ctl, Value: "requestBodyProcessor=URLENCODED"},
		{Type: seclangv1alpha1.Ctl, Value: "auditLogParts=ABCFHZ"},
		{Type: seclangv1alpha1.Setvar, Value: "tx.inbound_anomaly_score_threshold=100000"},
	}
	for _, action := range cases {
		rule := baseRule()
		rule.Spec.Chain[0].Actions.NonDisruptive = []seclangv1alpha1.NonDisruptiveAction{action}
		if _, err := EmitRule(&rule); err == nil {
			t.Fatalf("%s %s was accepted", action.Type, action.Value)
		}
	}
	rule := baseRule()
	rule.Spec.Chain[0].Actions.Disruptive = &seclangv1alpha1.DisruptiveAction{Type: seclangv1alpha1.Allow}
	if _, err := EmitRule(&rule); err == nil {
		t.Fatal("allow was accepted")
	}
}

func TestEmittedRuleMatchesTheChain(t *testing.T) {
	rule := baseRule()
	got, err := EmitRule(&rule)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "id:100001") || !strings.Contains(got, "@rx") {
		t.Fatal(got)
	}
}
