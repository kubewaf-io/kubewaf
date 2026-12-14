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

package v1alpha1

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	egv1a1 "github.com/envoyproxy/gateway/api/v1alpha1"
	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	"github.com/kubewaf-io/kubewaf/internal/provider/registry"
	"github.com/kubewaf-io/kubewaf/internal/resolve"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func TestWAFPolicyCompilesCRSAndRateLimit(t *testing.T) {
	c := testClient(t, readyRule(), platformProxy(), platformGateway())
	ctx := context.Background()
	obj := wafpolicy("edge")
	if err := c.Create(ctx, obj); err != nil {
		t.Fatal(err)
	}
	r := newWAFPolicyReconciler(c)
	if _, err := r.Reconcile(ctx, req("edge")); err != nil {
		t.Fatal(err)
	}
	ext := &egv1a1.EnvoyExtensionPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: "default", Name: "kubewaf-p-edge"}, ext); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(ext.Spec.DynamicModule)
	if !strings.Contains(string(raw), "Include @crs-setup.conf") || !strings.Contains(string(raw), "id:100001") {
		t.Fatalf("wafpolicy directives %s", raw)
	}
	ext.Status.Ancestors = []gatewayv1.PolicyAncestorStatus{{
		ControllerName: "gateway.envoyproxy.io/gatewayclass-controller",
		Conditions:     []metav1.Condition{{Type: string(gatewayv1.PolicyConditionAccepted), Status: metav1.ConditionTrue, Reason: "Accepted"}},
	}}
	if err := c.Status().Update(ctx, ext); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, req("edge")); err != nil {
		t.Fatal(err)
	}
	limit := &egv1a1.BackendTrafficPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: "default", Name: "kubewaf-ratelimit-edge-login"}, limit); err != nil {
		t.Fatal(err)
	}
	if limit.Spec.RateLimit == nil || limit.Spec.RateLimit.Local == nil || limit.Spec.RateLimit.Local.Rules[0].Limit.Requests != 10 {
		t.Fatalf("rate limit %+v", limit.Spec.RateLimit)
	}
	got := &wafv1alpha1.WAFPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: "default", Name: "edge"}, got); err != nil {
		t.Fatal(err)
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, conditionProgrammed)
	if cond == nil || cond.Status != metav1.ConditionTrue {
		t.Fatalf("programmed %+v", got.Status.Conditions)
	}
}

func TestWAFPolicyConflictsWithAnotherWAFPolicy(t *testing.T) {
	c := testClient(t, readyRule(), platformProxy(), platformGateway(), wafpolicy("edge"))
	ctx := context.Background()
	if err := c.Create(ctx, wafpolicy("app")); err != nil {
		t.Fatal(err)
	}
	r := newWAFPolicyReconciler(c)
	if _, err := r.Reconcile(ctx, req("app")); err != nil {
		t.Fatal(err)
	}
	got := &wafv1alpha1.WAFPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: "default", Name: "app"}, got); err != nil {
		t.Fatal(err)
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, conditionAccepted)
	if cond == nil || cond.Reason != reasonDualAttachment {
		t.Fatalf("accepted %+v", cond)
	}
	ext := &egv1a1.EnvoyExtensionPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: "default", Name: "kubewaf-p-app"}, ext); err == nil {
		t.Fatal("extension policy was written for a conflicting wafpolicy")
	}
}

func TestWAFPolicyRuleSetRefs(t *testing.T) {
	preset := readyRule()
	preset = preset.DeepCopy()
	preset.Name = "session-cookie"
	preset.Spec.Metadata.ID = 910101
	set := &wafv1alpha1.RuleSet{
		ObjectMeta: metav1.ObjectMeta{Name: "baseline", Namespace: "default", Labels: map[string]string{"kubewaf.io/tier": "baseline"}},
		Spec: wafv1alpha1.RuleSetSpec{RuleRefs: []wafv1alpha1.ObjectRef{{
			Group: seclangv1alpha1.GroupName, Kind: seclangv1alpha1.KindSecRule, Name: "session-cookie",
		}}},
	}
	obj := wafpolicy("immich")
	obj.Spec.CustomRules = nil
	obj.Spec.RateLimit = nil
	obj.Spec.CustomRules = []wafv1alpha1.RuleSelector{{Kind: "Exclusion", Name: "strict-chars"}}
	obj.Spec.RuleSetRefs = []wafv1alpha1.ObjectRef{{
		Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindRuleSet, Name: "baseline",
	}}
	drop := &wafv1alpha1.Exclusion{
		ObjectMeta: metav1.ObjectMeta{Name: "strict-chars", Namespace: "default"},
		Spec: wafv1alpha1.ExclusionSpec{
			Reason: "invalid characters outside the strict set",
			Rules:  wafv1alpha1.ExclusionRules{IDs: []int32{920273}},
		},
	}
	c := testClient(t, preset, set, drop, platformProxy(), platformGateway())
	ctx := context.Background()
	if err := c.Create(ctx, obj); err != nil {
		t.Fatal(err)
	}
	r := newWAFPolicyReconciler(c)
	if _, err := r.Reconcile(ctx, req("immich")); err != nil {
		t.Fatal(err)
	}
	ext := &egv1a1.EnvoyExtensionPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: "default", Name: "kubewaf-p-immich"}, ext); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(ext.Spec.DynamicModule)
	text := string(raw)
	pseudo := strings.Index(text, "SecRuleUpdateTargetByTag OWASP_CRS")
	rule := strings.Index(text, "id:910101")
	remove := strings.Index(text, "SecRuleRemoveById 920273")
	if pseudo < 0 || rule < pseudo || remove < rule {
		t.Fatalf("order pseudo=%d rule=%d remove=%d\n%s", pseudo, rule, remove, text)
	}
	got := &wafv1alpha1.WAFPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: "default", Name: "immich"}, got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Score == nil || got.Status.Score.Value < 1 || got.Status.Score.Grade == "" {
		t.Fatalf("score %+v", got.Status.Score)
	}
	if got.Status.RulesLoaded != 1 {
		t.Fatalf("rules %d", got.Status.RulesLoaded)
	}

	missing := obj.DeepCopy()
	missing.Name = "missing"
	missing.ResourceVersion = ""
	missing.UID = ""
	missing.Spec.RuleSetRefs[0].Name = "absent"
	if err := c.Create(ctx, missing); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, req("missing")); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, types.NamespacedName{Namespace: "default", Name: "missing"}, got); err != nil {
		t.Fatal(err)
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, conditionRulesResolved)
	if cond == nil || cond.Reason != reasonNotFound {
		t.Fatalf("missing ref %+v", cond)
	}

	appeared := preset.DeepCopy()
	appeared.Name = "from-absent"
	appeared.ResourceVersion = ""
	appeared.UID = ""
	appeared.Spec.Metadata.ID = 910102
	status := appeared.Status
	if err := c.Create(ctx, appeared); err != nil {
		t.Fatal(err)
	}
	appeared.Status = status
	if err := c.Status().Update(ctx, appeared); err != nil {
		t.Fatal(err)
	}
	absent := set.DeepCopy()
	absent.Name = "absent"
	absent.ResourceVersion = ""
	absent.UID = ""
	absent.Spec.RuleRefs[0].Name = "from-absent"
	if err := c.Create(ctx, absent); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, req("missing")); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, types.NamespacedName{Namespace: "default", Name: "missing"}, got); err != nil {
		t.Fatal(err)
	}
	cond = meta.FindStatusCondition(got.Status.Conditions, conditionRulesResolved)
	if cond == nil || cond.Status != metav1.ConditionTrue || cond.Reason != reasonReady {
		t.Fatalf("ruleset appeared %+v", cond)
	}
}

func TestWAFPolicyCRSPrecedence(t *testing.T) {
	crs := &wafv1alpha1.CRS{
		ObjectMeta: metav1.ObjectMeta{Name: "crs-pl4-media", Namespace: "default"},
		Spec:       wafv1alpha1.CRSSpec{Paranoia: 4},
	}
	set := &wafv1alpha1.RuleSet{
		ObjectMeta: metav1.ObjectMeta{Name: "media", Namespace: "default"},
		Spec: wafv1alpha1.RuleSetSpec{RuleRefs: []wafv1alpha1.ObjectRef{{
			Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindCRS, Name: "crs-pl4-media",
		}}},
	}
	obj := wafpolicy("immich")
	obj.Spec.CustomRules = nil
	obj.Spec.RateLimit = nil
	obj.Spec.RuleSetRefs = []wafv1alpha1.ObjectRef{{
		Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindRuleSet, Name: "media",
	}}
	c := testClient(t, crs, set, platformProxy(), platformGateway())
	ctx := context.Background()
	if err := c.Create(ctx, obj); err != nil {
		t.Fatal(err)
	}
	r := newWAFPolicyReconciler(c)
	if _, err := r.Reconcile(ctx, req("immich")); err != nil {
		t.Fatal(err)
	}
	ext := &egv1a1.EnvoyExtensionPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: "default", Name: "kubewaf-p-immich"}, ext); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(ext.Spec.DynamicModule)
	text := string(raw)
	if !strings.Contains(text, "tx.blocking_paranoia_level=4") || !strings.Contains(text, "tx.detection_paranoia_level=4") {
		t.Fatalf("paranoia setvars missing\n%s", text)
	}
	if strings.Contains(text, "SecRuleRemoveById") {
		t.Fatalf("CRS tuning must not remove rules\n%s", text)
	}
	got := &wafv1alpha1.WAFPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: "default", Name: "immich"}, got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Score == nil || got.Status.Score.Grade == "F" {
		t.Fatalf("score should use paranoia 4, got %+v findings %+v", got.Status.Score, got.Status.Findings)
	}

	other := crs.DeepCopy()
	other.Name = "other"
	other.ResourceVersion = ""
	other.UID = ""
	tie := set.DeepCopy()
	tie.Name = "tie"
	tie.ResourceVersion = ""
	tie.UID = ""
	tie.Spec.RuleRefs = append(tie.Spec.RuleRefs, wafv1alpha1.ObjectRef{
		Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindCRS, Name: "other",
	})
	if err := c.Create(ctx, other); err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, tie); err != nil {
		t.Fatal(err)
	}
	conflict := obj.DeepCopy()
	conflict.Name = "both"
	conflict.ResourceVersion = ""
	conflict.UID = ""
	conflict.Spec.RuleSetRefs[0].Name = "tie"
	if err := c.Create(ctx, conflict); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, req("both")); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, types.NamespacedName{Namespace: "default", Name: "both"}, got); err != nil {
		t.Fatal(err)
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, conditionRulesResolved)
	if cond == nil || cond.Reason != resolve.ReasonCRSConflict {
		t.Fatalf("two CRS objects %+v", cond)
	}
}

func newWAFPolicyReconciler(c client.Client) *WAFPolicyReconciler {
	return &WAFPolicyReconciler{Client: c, Registry: registry.New("envoy-gateway-system"), ProxyNamespace: "envoy-gateway-system"}
}

func wafpolicy(name string) *wafv1alpha1.WAFPolicy {
	return &wafv1alpha1.WAFPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: wafv1alpha1.WAFPolicySpec{
			TargetRefs: []gatewayv1.LocalPolicyTargetReference{{
				Group: "gateway.networking.k8s.io", Kind: "Gateway", Name: "eg",
			}},
			Mode: "Blocking",
			CustomRules: []wafv1alpha1.RuleSelector{{
				Kind: "SecRule", Name: "block-sqlmap",
			}},
			RateLimit: []wafv1alpha1.RateLimit{{
				Name: "login",
				TargetRef: gatewayv1.LocalPolicyTargetReference{
					Group: "gateway.networking.k8s.io", Kind: "HTTPRoute", Name: "login",
				},
				Requests: 10,
				Unit:     "Second",
			}},
		},
	}
}
