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
	"strings"
	"testing"

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestPermitEveryFromMode(t *testing.T) {
	selector := &metav1.LabelSelector{MatchLabels: map[string]string{"team": "a"}}
	labels := map[string]string{"team": "a", "kubernetes.io/metadata.name": "app"}
	cases := []struct {
		name    string
		policy  wafv1alpha1.AllowedNamespaces
		labels  map[string]string
		same    bool
		want    bool
		wantErr string
	}{
		{name: "empty means same", policy: wafv1alpha1.AllowedNamespaces{}, want: false},
		{name: "explicit same", policy: wafv1alpha1.AllowedNamespaces{From: wafv1alpha1.NamespacesFromSame}, want: false},
		{name: "same namespace", policy: wafv1alpha1.AllowedNamespaces{From: wafv1alpha1.NamespacesFromSame}, same: true, want: true},
		{name: "all", policy: wafv1alpha1.AllowedNamespaces{From: wafv1alpha1.NamespacesFromAll}, want: true},
		{name: "selector match", policy: wafv1alpha1.AllowedNamespaces{From: wafv1alpha1.NamespacesFromSelector, Selector: selector}, labels: labels, want: true},
		{name: "selector mismatch", policy: wafv1alpha1.AllowedNamespaces{From: wafv1alpha1.NamespacesFromSelector, Selector: selector}, labels: map[string]string{"team": "b"}, want: false},
		{name: "selector missing", policy: wafv1alpha1.AllowedNamespaces{From: wafv1alpha1.NamespacesFromSelector}, wantErr: "required"},
		{name: "selector on all", policy: wafv1alpha1.AllowedNamespaces{From: wafv1alpha1.NamespacesFromAll, Selector: selector}, wantErr: "must be unset"},
		{name: "selector on same", policy: wafv1alpha1.AllowedNamespaces{From: wafv1alpha1.NamespacesFromSame, Selector: selector}, wantErr: "must be unset"},
		{name: "unknown from", policy: wafv1alpha1.AllowedNamespaces{From: "Neighbors"}, wantErr: "unsupported"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			consumer, target := "app", "shared"
			if tc.same {
				target = consumer
			}
			got, err := wafv1alpha1.Permit(tc.policy, consumer, target, tc.labels)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatal(err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %v %v", got, err)
			}
		})
	}
}

func TestSelectorMatchAndLabelRemoval(t *testing.T) {
	rule := readyRule("shared", "block-sqlmap", 1)
	set := ruleSet("shared", "baseline", refNamed(seclangv1alpha1.KindSecRule, "block-sqlmap", ""))
	set.Spec.AllowedNamespaces = wafv1alpha1.AllowedNamespaces{
		From: wafv1alpha1.NamespacesFromSelector,
		Selector: &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{
			Key: "kubernetes.io/metadata.name", Operator: metav1.LabelSelectorOpIn, Values: []string{"app", "team-b"},
		}}},
	}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "app", Labels: map[string]string{
		"kubernetes.io/metadata.name": "app",
	}}}
	c := testClient(t, rule, set, ns)
	pol := policy("app", refNamed(wafv1alpha1.KindRuleSet, "baseline", "shared"))
	if _, err := pol.resolve(c); err != nil {
		t.Fatal(err)
	}
	mismatch := policy("other", refNamed(wafv1alpha1.KindRuleSet, "baseline", "shared"))
	other := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "other", Labels: map[string]string{
		"kubernetes.io/metadata.name": "other",
	}}}
	if err := c.Create(context.Background(), other); err != nil {
		t.Fatal(err)
	}
	if _, err := mismatch.resolve(c); reason(err) != ReasonRefNotPermitted {
		t.Fatal(err)
	}
	got := &corev1.Namespace{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: "app"}, got); err != nil {
		t.Fatal(err)
	}
	got.Labels = map[string]string{}
	if err := c.Update(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	_, err := pol.resolve(c)
	if reason(err) != ReasonRefNotPermitted || !contains(err.Error(), "RuleSet shared/baseline") {
		t.Fatal(err)
	}
}

func TestInvalidAllowedNamespacesFailsResolution(t *testing.T) {
	rule := readyRule("shared", "block-sqlmap", 1)
	set := ruleSet("shared", "baseline", refNamed(seclangv1alpha1.KindSecRule, "block-sqlmap", ""))
	set.Spec.AllowedNamespaces = wafv1alpha1.AllowedNamespaces{
		From:     wafv1alpha1.NamespacesFromAll,
		Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"team": "a"}},
	}
	_, err := New(testClient(t, rule, set)).Policy(context.Background(), "app", "edge", nil, []wafv1alpha1.ObjectRef{
		refNamed(wafv1alpha1.KindRuleSet, "baseline", "shared"),
	})
	if reason(err) != ReasonInvalidRef || !contains(err.Error(), "must be unset") {
		t.Fatal(err)
	}
}

func TestExclusionAllowedNamespaces(t *testing.T) {
	ex := &wafv1alpha1.Exclusion{
		ObjectMeta: metav1.ObjectMeta{Name: "session", Namespace: "shared"},
		Spec:       wafv1alpha1.ExclusionSpec{Reason: "cookie", Rules: wafv1alpha1.ExclusionRules{IDs: []int32{942100}}},
	}
	set := ruleSet("app", "local", refNamed(wafv1alpha1.KindExclusion, "session", "shared"))
	_, err := New(testClient(t, ex, set)).Policy(context.Background(), "app", "edge", nil, []wafv1alpha1.ObjectRef{
		refNamed(wafv1alpha1.KindRuleSet, "local", ""),
	})
	if reason(err) != ReasonRefNotPermitted || !contains(err.Error(), "Exclusion shared/session") {
		t.Fatal(err)
	}
	ex.Spec.AllowedNamespaces.From = wafv1alpha1.NamespacesFromAll
	exp, err := New(testClient(t, ex, set)).Expand(context.Background(), Referrer{
		Group: wafv1alpha1.GroupName, Kind: "WAFPolicy", Namespace: "app", Name: "edge",
	}, []wafv1alpha1.ObjectRef{refNamed(wafv1alpha1.KindRuleSet, "local", "")})
	if err != nil || len(exp.Exclusions) != 1 {
		t.Fatal(err, len(exp.Exclusions))
	}
}
