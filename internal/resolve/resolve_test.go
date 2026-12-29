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

package resolve

import (
	"context"
	"errors"
	"fmt"
	"testing"

	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	"github.com/kubewaf-io/kubewaf/internal/compile"

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestNamedRefAndNamespaceDefault(t *testing.T) {
	rule := readyRule("default", "block-sqlmap", 100001)
	set := ruleSet("default", "edge", refNamed(seclangv1alpha1.KindSecRule, "block-sqlmap", ""))
	pol := policy("default", refNamed(wafv1alpha1.KindRuleSet, "edge", ""))
	in, err := New(testClient(t, rule, set)).Policy(context.Background(), pol.ns, pol.name, pol.rules, pol.refs)
	if err != nil {
		t.Fatal(err)
	}
	if len(in.Rules) != 1 || in.Rules[0].Name != "block-sqlmap" {
		t.Fatalf("rules %+v", in.Rules)
	}
}

func TestSelectorSortsByName(t *testing.T) {
	a := readyRule("default", "b-rule", 2)
	a.Labels = map[string]string{"app": "edge"}
	b := readyRule("default", "a-rule", 1)
	b.Labels = map[string]string{"app": "edge"}
	other := readyRule("default", "skip", 3)
	sel := wafv1alpha1.ObjectRef{
		Group: seclangv1alpha1.GroupName, Kind: seclangv1alpha1.KindSecRule,
		Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "edge"}},
	}
	pol := policy("default")
	pol.rules = []wafv1alpha1.RuleSelector{{Kind: "SecRule", Selector: sel.Selector}}
	in, err := New(testClient(t, a, b, other)).Policy(context.Background(), pol.ns, pol.name, pol.rules, pol.refs)
	if err != nil {
		t.Fatal(err)
	}
	if len(in.Rules) != 2 || in.Rules[0].Name != "a-rule" || in.Rules[1].Name != "b-rule" {
		t.Fatalf("order %+v", names(in.Rules))
	}
	empty := pol
	empty.rules[0].Selector = &metav1.LabelSelector{MatchLabels: map[string]string{"app": "missing"}}
	_, err = New(testClient(t, a, b)).Policy(context.Background(), empty.ns, empty.name, empty.rules, empty.refs)
	if reason(err) != ReasonSelectorEmpty {
		t.Fatal(err)
	}
}

func TestNestedCompositionOrder(t *testing.T) {
	baseRule := readyRule("app", "base-rule", 1)
	javaRule := readyRule("app", "java-rule", 2)
	frontRule := readyRule("app", "front-rule", 3)
	base := ruleSet("app", "base", refNamed(seclangv1alpha1.KindSecRule, "base-rule", ""))
	java := ruleSet("app", "java",
		refNamed(wafv1alpha1.KindRuleSet, "base", ""),
		refNamed(seclangv1alpha1.KindSecRule, "java-rule", ""))
	front := ruleSet("app", "java-frontend",
		refNamed(wafv1alpha1.KindRuleSet, "java", ""),
		refNamed(seclangv1alpha1.KindSecRule, "front-rule", ""))
	pol := policy("app", refNamed(wafv1alpha1.KindRuleSet, "java-frontend", ""))
	in, err := New(testClient(t, baseRule, javaRule, frontRule, base, java, front)).Policy(context.Background(), pol.ns, pol.name, pol.rules, pol.refs)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(in.Rules); len(got) != 3 || got[0] != "base-rule" || got[1] != "java-rule" || got[2] != "front-rule" {
		t.Fatalf("order %v", got)
	}
}

func TestCycleAndCrossNamespaceCycle(t *testing.T) {
	self := ruleSet("app", "loop", refNamed(wafv1alpha1.KindRuleSet, "loop", ""))
	_, err := New(testClient(t, self)).Policy(context.Background(), "app", "edge", nil, []wafv1alpha1.ObjectRef{refNamed(wafv1alpha1.KindRuleSet, "loop", "")})
	if reason(err) != ReasonCycle {
		t.Fatal(err)
	}
	a := ruleSet("ns-a", "a", refNamed(wafv1alpha1.KindRuleSet, "b", "ns-b"))
	b := ruleSet("ns-b", "b", refNamed(wafv1alpha1.KindRuleSet, "a", "ns-a"))
	a.Spec.AllowedNamespaces.From = wafv1alpha1.NamespacesFromAll
	b.Spec.AllowedNamespaces.From = wafv1alpha1.NamespacesFromAll
	pol := policy("ns-a", refNamed(wafv1alpha1.KindRuleSet, "a", ""))
	_, err = New(testClient(t, a, b)).Policy(context.Background(), pol.ns, pol.name, pol.rules, pol.refs)
	if reason(err) != ReasonCycle {
		t.Fatal(err)
	}
}

func TestDuplicateObjectAndID(t *testing.T) {
	rule := readyRule("app", "once", 7)
	set := ruleSet("app", "twice",
		refNamed(seclangv1alpha1.KindSecRule, "once", ""),
		refNamed(seclangv1alpha1.KindSecRule, "once", ""))
	_, err := New(testClient(t, rule, set)).Policy(context.Background(), "app", "edge", nil, []wafv1alpha1.ObjectRef{refNamed(wafv1alpha1.KindRuleSet, "twice", "")})
	if reason(err) != ReasonDuplicate {
		t.Fatal(err)
	}
	left := readyRule("app", "left", 7)
	right := readyRule("app", "right", 7)
	both := ruleSet("app", "ids",
		refNamed(seclangv1alpha1.KindSecRule, "left", ""),
		refNamed(seclangv1alpha1.KindSecRule, "right", ""))
	_, err = New(testClient(t, left, right, both)).Policy(context.Background(), "app", "edge", nil, []wafv1alpha1.ObjectRef{refNamed(wafv1alpha1.KindRuleSet, "ids", "")})
	if reason(err) != ReasonDuplicateID {
		t.Fatal(err)
	}
}

func TestCrossNamespaceAllowedNamespaces(t *testing.T) {
	rule := readyRule("security-team", "block-sqlmap", 910001)
	set := ruleSet("security-team", "scanners", refNamed(seclangv1alpha1.KindSecRule, "block-sqlmap", ""))
	missing := policy("feature-team", refNamed(wafv1alpha1.KindRuleSet, "scanners", "security-team"))
	c := testClient(t, rule, set)
	_, denied := missing.resolve(c)
	if reason(denied) != ReasonRefNotPermitted || !contains(denied.Error(), "RuleSet security-team/scanners") {
		t.Fatal(denied)
	}
	absent := missing
	refs := append([]wafv1alpha1.ObjectRef{}, missing.refs...)
	refs[0].Name = "does-not-exist"
	absent.refs = refs
	_, hidden := absent.resolve(c)
	if reason(hidden) != ReasonNotFound || !contains(hidden.Error(), "does-not-exist") {
		t.Fatal(hidden)
	}
	var hiddenErr *Error
	if !errors.As(hidden, &hiddenErr) || hiddenErr.Namespace != "security-team" || hiddenErr.Kind != wafv1alpha1.KindRuleSet || hiddenErr.Name != "does-not-exist" || hiddenErr.FromNamespace != "feature-team" {
		t.Fatalf("not found target: %#v", hiddenErr)
	}
	opened := set.DeepCopy()
	opened.Spec.AllowedNamespaces.From = wafv1alpha1.NamespacesFromAll
	in, err := New(testClient(t, rule, opened)).Policy(context.Background(), missing.ns, missing.name, missing.rules, missing.refs)
	if err != nil || len(in.Rules) != 1 {
		t.Fatal(err, len(in.Rules))
	}
	sameOnly := set.DeepCopy()
	sameOnly.Spec.AllowedNamespaces.From = wafv1alpha1.NamespacesFromSame
	_, err = New(testClient(t, rule, sameOnly)).Policy(context.Background(), missing.ns, missing.name, missing.rules, missing.refs)
	if reason(err) != ReasonRefNotPermitted {
		t.Fatal(err)
	}
}

func TestNestedEdgeUsesTheTargetAllowedNamespaces(t *testing.T) {
	rule := readyRule("leaf-ns", "block-sqlmap", 1)
	inner := ruleSet("leaf-ns", "inner", refNamed(seclangv1alpha1.KindSecRule, "block-sqlmap", ""))
	outer := ruleSet("security-team", "scanners", refNamed(wafv1alpha1.KindRuleSet, "inner", "leaf-ns"))
	outer.Spec.AllowedNamespaces.From = wafv1alpha1.NamespacesFromAll
	pol := policy("feature-team", refNamed(wafv1alpha1.KindRuleSet, "scanners", "security-team"))
	_, err := New(testClient(t, rule, inner, outer)).Policy(context.Background(), pol.ns, pol.name, pol.rules, pol.refs)
	if reason(err) != ReasonRefNotPermitted || !contains(err.Error(), "RuleSet leaf-ns/inner") {
		t.Fatal(err)
	}
	inner.Spec.AllowedNamespaces.From = wafv1alpha1.NamespacesFromAll
	in, err := New(testClient(t, rule, inner, outer)).Policy(context.Background(), pol.ns, pol.name, pol.rules, pol.refs)
	if err != nil || len(in.Rules) != 1 {
		t.Fatal(err)
	}
}

func TestRuleSetNamesCRSInTheSameNamespace(t *testing.T) {
	obj := &wafv1alpha1.CRS{
		ObjectMeta: metav1.ObjectMeta{Name: "crs-pl4-media", Namespace: "waf-security"},
		Spec:       wafv1alpha1.CRSSpec{Paranoia: 4},
	}
	preset := ruleSet("waf-security", "preset-immich", refNamed(wafv1alpha1.KindCRS, "crs-pl4-media", ""))
	preset.Spec.AllowedNamespaces.From = wafv1alpha1.NamespacesFromAll
	exp, err := New(testClient(t, obj, preset)).Expand(context.Background(), Referrer{
		Group: "waf.kubewaf.io", Kind: "WAFPolicy", Namespace: "buttah-cloud-prod", Name: "immich",
	}, []wafv1alpha1.ObjectRef{refNamed(wafv1alpha1.KindRuleSet, "preset-immich", "waf-security")})
	if err != nil || len(exp.CRS) != 1 || exp.CRS[0].Object.Spec.Paranoia != 4 || exp.CRS[0].RuleSetNamespace != "waf-security" {
		t.Fatal(err, exp.CRS)
	}
	got, err := SelectCRS("buttah-cloud-prod", exp.CRS)
	if err != nil || got.Spec == nil || got.Spec.Paranoia != 4 || got.Winner != "waf-security/crs-pl4-media" {
		t.Fatal(err, got)
	}
}

func TestCrossNamespaceSecRuleStaysInTheReferrerNamespace(t *testing.T) {
	rule := readyRule("other", "remote", 2)
	set := ruleSet("default", "local", refNamed(seclangv1alpha1.KindSecRule, "remote", "other"))
	set.Spec.AllowedNamespaces.From = wafv1alpha1.NamespacesFromAll
	_, err := New(testClient(t, rule, set)).Policy(context.Background(), "default", "edge", nil, []wafv1alpha1.ObjectRef{
		refNamed(wafv1alpha1.KindRuleSet, "local", ""),
	})
	if reason(err) != ReasonRefNotPermitted || !contains(err.Error(), "SecRule other/remote") {
		t.Fatal(err)
	}
}

func TestClusterRuleSetKindIsRejected(t *testing.T) {
	pol := policy("app", wafv1alpha1.ObjectRef{
		Group: seclangv1alpha1.GroupName, Kind: "ClusterRuleSet", Name: "leaves",
	})
	_, err := New(testClient(t)).Policy(context.Background(), pol.ns, pol.name, pol.rules, pol.refs)
	if reason(err) != ReasonInvalidRef {
		t.Fatal(err)
	}
}

func TestExpansionLimitCountsRuleSetsAndCustomRules(t *testing.T) {
	if maxExpanded != 1024 {
		t.Fatalf("maxExpanded = %d, want 1024", maxExpanded)
	}

	// customRules are expanded first, then ruleSetRefs. The RuleSet itself counts.
	build := func(selected int) (client.Client, testPol) {
		t.Helper()
		objs := make([]client.Object, 0, selected+2)
		objs = append(objs, readyRule("app", "custom", 1))
		for i := 0; i < selected; i++ {
			rule := readyRule("app", fmt.Sprintf("rule-%04d", i), i+2)
			rule.Labels = map[string]string{"app": "edge"}
			objs = append(objs, rule)
		}
		set := ruleSet("app", "all", wafv1alpha1.ObjectRef{
			Group: seclangv1alpha1.GroupName, Kind: seclangv1alpha1.KindSecRule,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "edge"}},
		})
		objs = append(objs, set)
		pol := policy("app", refNamed(wafv1alpha1.KindRuleSet, "all", ""))
		pol.rules = []wafv1alpha1.RuleSelector{{Kind: seclangv1alpha1.KindSecRule, Name: "custom"}}
		return testClient(t, objs...), pol
	}

	c, pol := build(maxExpanded - 2)
	in, err := pol.resolve(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(in.Rules) != maxExpanded-1 {
		t.Fatalf("rules %d, want %d", len(in.Rules), maxExpanded-1)
	}

	c, pol = build(maxExpanded - 1)
	_, err = pol.resolve(c)
	if reason(err) != ReasonDepthExceeded || err.Error() != fmt.Sprintf("expansion stopped at %d objects", maxExpanded) {
		t.Fatal(err)
	}
}

func TestCrowdSecCollectionAllowedNamespaces(t *testing.T) {
	col := readyCrowd("shared", "vpatch")
	set := ruleSet("app", "local", refNamed(wafv1alpha1.KindCrowdSecCollection, "vpatch", "shared"))
	_, err := New(testClient(t, col, set)).Policy(context.Background(), "app", "edge", nil, []wafv1alpha1.ObjectRef{
		refNamed(wafv1alpha1.KindRuleSet, "local", ""),
	})
	if reason(err) != ReasonRefNotPermitted || !contains(err.Error(), "CrowdSecCollection shared/vpatch") {
		t.Fatal(err)
	}
	col.Spec.AllowedNamespaces.From = wafv1alpha1.NamespacesFromAll
	in, err := New(testClient(t, col, set)).Policy(context.Background(), "app", "edge", nil, []wafv1alpha1.ObjectRef{
		refNamed(wafv1alpha1.KindRuleSet, "local", ""),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(in.CrowdSec) != 1 || len(in.CrowdSec[0].Lines) == 0 || len(in.CrowdSec[0].IDs) == 0 {
		t.Fatalf("crowdsec %+v", in.CrowdSec)
	}
	col.Status.Conditions = nil
	_, err = New(testClient(t, col, set)).Policy(context.Background(), "app", "edge", nil, []wafv1alpha1.ObjectRef{
		refNamed(wafv1alpha1.KindRuleSet, "local", ""),
	})
	if reason(err) != ReasonNotReady {
		t.Fatal(err)
	}
}

func readyCrowd(namespace, name string) *wafv1alpha1.CrowdSecCollection {
	col := &wafv1alpha1.CrowdSecCollection{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec: wafv1alpha1.CrowdSecCollectionSpec{
			Name: "crowdsecurity/vpatch-test",
			AppsecRules: []wafv1alpha1.AppSecRule{{
				Name:        "crowdsecurity/vpatch-test",
				Description: "test",
				Rules: []wafv1alpha1.AppSecRuleItem{{
					Zones: []string{"ARGS"},
					Match: &wafv1alpha1.AppSecMatch{Type: "contains", Value: "sqlmap"},
				}},
			}},
		},
	}
	apimeta.SetStatusCondition(&col.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Compiled"})
	return col
}

func readyRule(namespace, name string, id int) *seclangv1alpha1.SecRule {
	rule := &seclangv1alpha1.SecRule{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec: seclangv1alpha1.SecRuleSpec{
			Metadata: seclangv1alpha1.Metadata{ID: id, Phase: 1},
			Chain: []seclangv1alpha1.ChainLink{{
				Targets:  []seclangv1alpha1.Target{{Name: "REQUEST_URI"}},
				Operator: seclangv1alpha1.Operator{Name: "rx", Value: "x"},
				Actions:  &seclangv1alpha1.Actions{Disruptive: &seclangv1alpha1.DisruptiveAction{Type: "deny"}},
			}},
		},
	}
	apimeta.SetStatusCondition(&rule.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Compiled"})
	return rule
}

func ruleSet(namespace, name string, refs ...wafv1alpha1.ObjectRef) *wafv1alpha1.RuleSet {
	return &wafv1alpha1.RuleSet{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec:       wafv1alpha1.RuleSetSpec{RuleRefs: refs},
	}
}

func refNamed(kind, name, namespace string) wafv1alpha1.ObjectRef {
	group := seclangv1alpha1.GroupName
	switch kind {
	case wafv1alpha1.KindRuleSet, wafv1alpha1.KindInclude, wafv1alpha1.KindCRS, wafv1alpha1.KindExclusion, wafv1alpha1.KindCrowdSecCollection:
		group = wafv1alpha1.GroupName
	}
	return wafv1alpha1.ObjectRef{Group: group, Kind: kind, Name: name, Namespace: namespace}
}

type testPol struct {
	ns, name string
	rules    []wafv1alpha1.RuleSelector
	refs     []wafv1alpha1.ObjectRef
}

func policy(namespace string, refs ...wafv1alpha1.ObjectRef) testPol {
	return testPol{ns: namespace, name: "edge", refs: refs}
}

func (p testPol) resolve(c client.Client) (compile.Input, error) {
	return New(c).Policy(context.Background(), p.ns, p.name, p.rules, p.refs)
}

func testClient(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	s := runtime.NewScheme()
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := seclangv1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := wafv1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).Build()
}

func reason(err error) string {
	var re *Error
	if errors.As(err, &re) {
		return re.Reason
	}
	return ""
}

func names(rules []seclangv1alpha1.SecRule) []string {
	out := make([]string, 0, len(rules))
	for _, rule := range rules {
		out = append(out, rule.Name)
	}
	return out
}

func contains(s, part string) bool {
	return len(part) == 0 || (len(s) >= len(part) && (s == part || indexOf(s, part) >= 0))
}

func indexOf(s, part string) int {
	for i := 0; i+len(part) <= len(s); i++ {
		if s[i:i+len(part)] == part {
			return i
		}
	}
	return -1
}
