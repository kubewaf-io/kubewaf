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
	"testing"

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestBuildWAFPolicyOrdersCRSAndExclusions(t *testing.T) {
	inbound := int32(5)
	rule := seclangv1alpha1.SecRule{Spec: seclangv1alpha1.SecRuleSpec{
		Order:    1000,
		Metadata: seclangv1alpha1.Metadata{ID: 100001, Phase: 1},
		Chain: []seclangv1alpha1.ChainLink{{
			Targets:  []seclangv1alpha1.Target{{Name: seclangv1alpha1.REQUEST_HEADERS, Selector: "User-Agent"}},
			Operator: seclangv1alpha1.Operator{Name: seclangv1alpha1.Rx, Value: "sqlmap"},
			Actions:  &seclangv1alpha1.Actions{Disruptive: &seclangv1alpha1.DisruptiveAction{Type: seclangv1alpha1.Deny}},
		}},
	}}
	rule.Name = "block-sqlmap"
	bundle, err := BuildWAFPolicy(WAFPolicyInput{
		Namespace: "default",
		Name:      "edge",
		Spec: wafv1alpha1.WAFPolicySpec{
			Mode:       "Blocking",
			Inspection: "RequestOnly",
		},
		CRS: &wafv1alpha1.CRSSpec{
			Paranoia:                2,
			InboundAnomalyThreshold: &inbound,
		},
		Rules: []seclangv1alpha1.SecRule{rule},
		Exclusions: []wafv1alpha1.Exclusion{
			exclusion("default", "password", nil, []int32{942100}, nil, []string{"ARGS:password"}),
			exclusion("default", "drop-942100", nil, []int32{942100}, nil, nil),
			exclusion("default", "drop-xss", nil, nil, []string{"attack-xss"}, nil),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Name != "p-edge" || bundle.Engine != "On" {
		t.Fatalf("bundle %+v", bundle)
	}
	before := bundle.Before
	after := bundle.After
	if !strings.Contains(before, "Include @crs-setup.conf") || !strings.Contains(before, "id:900991") {
		t.Fatalf("before\n%s", before)
	}
	setup := strings.Index(before, "Include @crs-setup.conf")
	action := strings.Index(before, "id:900991")
	if setup < 0 || action < setup {
		t.Fatalf("paranoia action must follow crs-setup\n%s", before)
	}
	if !strings.Contains(before, "tx.blocking_paranoia_level=2") || !strings.Contains(before, "tx.inbound_anomaly_score_threshold=5") {
		t.Fatalf("setvar missing\n%s", before)
	}
	owasp := strings.Index(after, "Include @owasp_crs/*.conf")
	custom := strings.Index(after, "id:100001")
	remove := strings.Index(after, "SecRuleRemoveById 942100")
	tag := strings.Index(after, "SecRuleRemoveByTag attack-xss")
	update := strings.Index(after, `SecRuleUpdateTargetById 942100 "!ARGS:password"`)
	pseudo := strings.Index(after, pseudoHeaderExclusion)
	summary := strings.Index(after, "id:980100")
	if owasp < 0 || custom < owasp || pseudo < custom || update < pseudo || remove < update || tag < remove || summary < tag {
		t.Fatalf("after order\n%s", after)
	}
	if !strings.HasPrefix(before, "SecDebugLogLevel 0\n") {
		t.Fatalf("debug log level\n%s", before)
	}
	// Coraza v3.8.2 requires \" inside the double-quoted action argument.
	// The engine unescapes those quotes before the msg is logged.
	if !strings.Contains(after, `\"event\":\"kubewaf.block\"`) || !strings.Contains(after, `\"policy_kind\":\"WAFPolicy\"`) {
		t.Fatalf("summary line\n%s", after)
	}
	if err := ParseWAFPolicy(bundle); err != nil {
		t.Fatal(err)
	}
}

func TestRuleSetLinesFollowThePseudoHeader(t *testing.T) {
	action := seclangv1alpha1.SecAction{Spec: seclangv1alpha1.SecActionSpec{
		Metadata: seclangv1alpha1.Metadata{ID: 910102, Phase: 1},
		Actions: &seclangv1alpha1.Actions{
			Disruptive:    &seclangv1alpha1.DisruptiveAction{Type: seclangv1alpha1.Pass},
			NonDisruptive: []seclangv1alpha1.NonDisruptiveAction{{Type: seclangv1alpha1.Nolog}, {Type: seclangv1alpha1.Ctl, Value: "ruleRemoveTargetByTag=attack-xss;ARGS:c"}},
		},
	}}
	action.Name = "args-c"
	bundle, err := BuildWAFPolicy(WAFPolicyInput{
		Namespace: "buttah-cloud-prod", Name: "immich",
		Spec:           wafv1alpha1.WAFPolicySpec{Mode: "Blocking"},
		CRS:            &wafv1alpha1.CRSSpec{Paranoia: 4},
		RuleSetActions: []seclangv1alpha1.SecAction{action},
		Exclusions: []wafv1alpha1.Exclusion{
			exclusion("buttah-cloud-prod", "strict-chars", nil, []int32{920273}, nil, nil),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	after := bundle.After
	pseudo := strings.Index(after, pseudoHeaderExclusion)
	preset := strings.Index(after, `SecRuleUpdateTargetByTag attack-xss "!ARGS:c"`)
	remove := strings.Index(after, "SecRuleRemoveById 920273")
	if pseudo < 0 || preset < pseudo || remove < preset {
		t.Fatalf("order\n%s", after)
	}
}

func TestDetectionParanoiaAndRemovals(t *testing.T) {
	detection := int32(4)
	bundle, err := BuildWAFPolicy(WAFPolicyInput{
		Namespace: "buttah-cloud-prod", Name: "immich",
		Spec: wafv1alpha1.WAFPolicySpec{Mode: "Blocking"},
		CRS:  &wafv1alpha1.CRSSpec{Paranoia: 2, DetectionParanoia: &detection},
		Exclusions: []wafv1alpha1.Exclusion{
			exclusion("buttah-cloud-prod", "strict-chars", nil, []int32{920273}, nil, nil),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(bundle.Before, "tx.blocking_paranoia_level=2") || !strings.Contains(bundle.Before, "tx.detection_paranoia_level=4") {
		t.Fatalf("setvars\n%s", bundle.Before)
	}
	if strings.Index(bundle.Before, "Include @crs-setup.conf") > strings.Index(bundle.Before, "tx.blocking_paranoia_level=2") {
		t.Fatalf("paranoia action must follow the setup include\n%s", bundle.Before)
	}
	if strings.Index(bundle.After, "Include @owasp_crs/*.conf") > strings.Index(bundle.After, "SecRuleRemoveById 920273") {
		t.Fatalf("removal must follow the CRS include\n%s", bundle.After)
	}
	low := int32(1)
	if _, err := BuildWAFPolicy(WAFPolicyInput{
		Namespace: "ns", Name: "bad",
		CRS: &wafv1alpha1.CRSSpec{Paranoia: 3, DetectionParanoia: &low},
	}); err == nil {
		t.Fatal("detection paranoia below blocking was accepted")
	}
}

func exclusion(namespace, name string, match *wafv1alpha1.ExclusionMatch, ids []int32, tags, targets []string) wafv1alpha1.Exclusion {
	obj := wafv1alpha1.Exclusion{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}}
	obj.Spec.Reason = "test"
	obj.Spec.Rules.IDs = ids
	obj.Spec.Rules.Tags = tags
	obj.Spec.Targets = targets
	obj.Spec.Match = match
	return obj
}

func TestDetectionOnlyModeCompiles(t *testing.T) {
	bundle, err := BuildWAFPolicy(WAFPolicyInput{
		Namespace: "ns", Name: "edge",
		Spec: wafv1alpha1.WAFPolicySpec{Mode: "DetectionOnly"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Engine != "DetectionOnly" {
		t.Fatal(bundle.Engine)
	}
	inc := wafv1alpha1.Include{ObjectMeta: metav1.ObjectMeta{Name: "extra"}}
	inc.Spec.ConfigMapRef = &wafv1alpha1.ConfigMapKeyRef{Name: "rules", Key: "extra.conf"}
	bad := IncludeInput{Include: inc, Content: "SecRuleEngine DetectionOnly\n"}
	if _, err := BuildWAFPolicy(WAFPolicyInput{
		Namespace: "ns", Name: "edge",
		Spec:            wafv1alpha1.WAFPolicySpec{Mode: "DetectionOnly"},
		RuleSetIncludes: []IncludeInput{bad},
	}); err == nil {
		t.Fatal("user DetectionOnly was accepted")
	}
}

func TestRuleSetIncludeBodyIsCheckedAndWritten(t *testing.T) {
	inc := wafv1alpha1.Include{ObjectMeta: metav1.ObjectMeta{Name: "extra"}}
	inc.Spec.ConfigMapRef = &wafv1alpha1.ConfigMapKeyRef{Name: "rules", Key: "extra.conf"}
	bad := IncludeInput{Include: inc, Content: "SecRule ARGS \"@inspectFile /bin/true\" \"id:9,phase:1,pass,nolog\"\n"}
	if _, err := BuildWAFPolicy(WAFPolicyInput{Namespace: "ns", Name: "edge", RuleSetIncludes: []IncludeInput{bad}}); err == nil {
		t.Fatal("disallowed include body was accepted")
	}
	good := bad
	good.Content = "SecRule ARGS \"@rx sqlmap\" \"id:9,phase:1,deny,nolog\"\n"
	bundle, err := BuildWAFPolicy(WAFPolicyInput{Namespace: "ns", Name: "edge", RuleSetIncludes: []IncludeInput{good}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(bundle.After, "@rx sqlmap") {
		t.Fatalf("include body was not written\n%s", bundle.After)
	}
}

func TestCustomRuleWithCRSOrderStillFollowsTheInclude(t *testing.T) {
	rule := seclangv1alpha1.SecRule{Spec: seclangv1alpha1.SecRuleSpec{
		Order:    10,
		Metadata: seclangv1alpha1.Metadata{ID: 100001, Phase: 1},
		Chain: []seclangv1alpha1.ChainLink{{
			Targets:  []seclangv1alpha1.Target{{Name: seclangv1alpha1.REQUEST_URI}},
			Operator: seclangv1alpha1.Operator{Name: seclangv1alpha1.Rx, Value: "sqlmap"},
			Actions:  &seclangv1alpha1.Actions{Disruptive: &seclangv1alpha1.DisruptiveAction{Type: seclangv1alpha1.Deny}},
		}},
	}}
	rule.Name = "block-sqlmap"
	bundle, err := BuildWAFPolicy(WAFPolicyInput{
		Namespace: "default", Name: "edge",
		Spec:  wafv1alpha1.WAFPolicySpec{Mode: "Blocking"},
		Rules: []seclangv1alpha1.SecRule{rule},
	})
	if err != nil {
		t.Fatal(err)
	}
	owasp := strings.Index(bundle.After, "Include @owasp_crs/*.conf")
	custom := strings.Index(bundle.After, "id:100001")
	if owasp < 0 || custom < owasp {
		t.Fatalf("custom rule sorted before CRS include\n%s", bundle.After)
	}
}

func TestUpdateAfterRemoveIsRejected(t *testing.T) {
	_, err := BuildWAFPolicy(WAFPolicyInput{
		Namespace: "default", Name: "edge",
		Exclusions: []wafv1alpha1.Exclusion{
			exclusion("default", "drop", nil, []int32{942100}, nil, nil),
			exclusion("default", "password", nil, []int32{942100}, nil, []string{"ARGS:password"}),
		},
	})
	if err == nil || !strings.Contains(err.Error(), "follows SecRuleRemoveById") {
		t.Fatal(err)
	}
}

func TestRangeRemovalBlocksALaterUpdate(t *testing.T) {
	err := ParseRemovalLines([]string{
		"SecRuleRemoveById 941100-941200",
		`SecRuleUpdateTargetById 941150 "!ARGS:password"`,
	})
	if err == nil || !strings.Contains(err.Error(), "follows SecRuleRemoveById") {
		t.Fatal(err)
	}
	err = ParseRemovalLines([]string{
		"SecRuleRemoveById 941100 941110",
		`SecRuleUpdateTargetById 941110 "!ARGS:password"`,
	})
	if err == nil || !strings.Contains(err.Error(), "follows SecRuleRemoveById") {
		t.Fatal(err)
	}
}

func TestManyExclusionsCompile(t *testing.T) {
	items := make([]wafv1alpha1.Exclusion, 70)
	for i := range items {
		items[i] = exclusion("default", fmt.Sprintf("drop-%d", i), nil, []int32{int32(100000 + i)}, nil, nil)
	}
	if _, err := BuildWAFPolicy(WAFPolicyInput{
		Namespace: "default", Name: "edge",
		Exclusions: items,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDuplicateExclusionIsEmittedOnce(t *testing.T) {
	one := exclusion("default", "drop", &wafv1alpha1.ExclusionMatch{Paths: []wafv1alpha1.ExclusionPath{{Exact: "/api"}}}, []int32{942100}, nil, nil)
	bundle, err := BuildWAFPolicy(WAFPolicyInput{
		Namespace: "default", Name: "edge",
		Exclusions: []wafv1alpha1.Exclusion{one, one},
	})
	if err != nil {
		t.Fatal(err)
	}
	id := ExclusionRuleID("default", "drop")
	if strings.Count(bundle.Before+"\n"+bundle.After, fmt.Sprintf("id:%d", id)) != 1 {
		t.Fatalf("duplicate exclusion id\n%s\n%s", bundle.Before, bundle.After)
	}
}

func TestCrowdSecCollectionPlacement(t *testing.T) {
	custom := `SecRule REQUEST_FILENAME "@endsWith /util/php/eval-stdin.php" "id:424242,phase:2,deny,log,msg:'phpunit',tag:'crowdsec-test'"`
	shared := `SecRule ARGS_GET "@contains sqlmap" "id:424243,phase:2,deny,log,msg:'sqlmap',tag:'crowdsec-test'"`
	bundle, err := BuildWAFPolicy(WAFPolicyInput{
		Namespace: "default", Name: "edge",
		Spec: wafv1alpha1.WAFPolicySpec{Mode: "Blocking"},
		CrowdSec: []CrowdSecInput{{
			Namespace: "default", Name: "vpatch", Order: 1000, Lines: []string{custom},
		}},
		RuleSetCrowdSec: []CrowdSecInput{{
			Namespace: "shared", Name: "vpatch", Lines: []string{shared},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	after := bundle.After
	owasp := strings.Index(after, "Include @owasp_crs/*.conf")
	customAt := strings.Index(after, "id:424242")
	pseudo := strings.Index(after, pseudoHeaderExclusion)
	sharedAt := strings.Index(after, "id:424243")
	summary := strings.Index(after, "id:980100")
	if owasp < 0 || customAt < owasp || pseudo < customAt || sharedAt < pseudo || summary < sharedAt {
		t.Fatalf("after order\n%s", after)
	}
	if err := ParseWAFPolicy(bundle); err != nil {
		t.Fatal(err)
	}
}

func TestParseWAFPolicySeesADuplicateRuleID(t *testing.T) {
	err := ParseWAFPolicy(Bundle{
		Before: "SecRule ARGS \"@rx a\" \"id:1,phase:1,pass,nolog\"\n",
		After:  "SecRule ARGS \"@rx b\" \"id:2,phase:1,pass,nolog\"\nSecRule ARGS \"@rx c\" \"id:2,phase:1,pass,nolog\"\n",
	})
	if err == nil {
		t.Fatal("duplicate id was accepted")
	}
}
