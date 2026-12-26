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

package webhook

import (
	"strings"
	"testing"

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	"github.com/kubewaf-io/kubewaf/internal/resolve"
	corev1 "k8s.io/api/core/v1"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func TestV1Alpha1SecRuleParse(t *testing.T) {
	v := &SecRuleV1Alpha1{}
	ok := &seclangv1alpha1.SecRule{
		ObjectMeta: metav1.ObjectMeta{Name: "block-sqlmap"},
		Spec: seclangv1alpha1.SecRuleSpec{
			Metadata: seclangv1alpha1.Metadata{ID: 100001, Phase: 1, Message: "scanner"},
			Chain: []seclangv1alpha1.ChainLink{{
				Targets:  []seclangv1alpha1.Target{{Name: seclangv1alpha1.REQUEST_HEADERS, Selector: "User-Agent"}},
				Operator: seclangv1alpha1.Operator{Name: seclangv1alpha1.Rx, Value: "(?i)sqlmap"},
				Actions: &seclangv1alpha1.Actions{
					Disruptive: &seclangv1alpha1.DisruptiveAction{Type: seclangv1alpha1.Deny},
					Data:       []seclangv1alpha1.DataAction{{Type: seclangv1alpha1.Status, Value: "403"}},
				},
			}},
		},
	}
	if _, err := v.ValidateCreate(t.Context(), ok); err != nil {
		t.Fatal(err)
	}
	bad := ok.DeepCopy()
	bad.Spec.Chain[0].Operator.Value = "("
	if _, err := v.ValidateCreate(t.Context(), bad); err == nil {
		t.Fatal("broken regex should fail Coraza parse")
	}
}

func TestV1Alpha1IncludeAndPolicy(t *testing.T) {
	inc := &wafv1alpha1.Include{
		ObjectMeta: metav1.ObjectMeta{Name: "crs-setup"},
		Spec:       wafv1alpha1.IncludeSpec{VirtualPath: "@crs-setup.conf"},
	}
	if _, err := (&IncludeV1Alpha1{}).ValidateCreate(t.Context(), inc); err != nil {
		t.Fatal(err)
	}
	glob := inc.DeepCopy()
	glob.Spec.VirtualPath = "@owasp_crs/*.conf"
	if _, err := (&IncludeV1Alpha1{}).ValidateCreate(t.Context(), glob); err != nil {
		t.Fatal(err)
	}
	both := inc.DeepCopy()
	both.Spec.ConfigMapRef = &wafv1alpha1.ConfigMapKeyRef{Name: "c", Key: "a.conf"}
	if _, err := (&IncludeV1Alpha1{}).ValidateCreate(t.Context(), both); err == nil {
		t.Fatal("two sources")
	}
}

func TestIncludeWebhookReadsConfigMap(t *testing.T) {
	inc := &wafv1alpha1.Include{
		ObjectMeta: metav1.ObjectMeta{Name: "extra", Namespace: "default"},
		Spec:       wafv1alpha1.IncludeSpec{ConfigMapRef: &wafv1alpha1.ConfigMapKeyRef{Name: "rules", Key: "extra.conf"}},
	}
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "rules", Namespace: "default"}, Data: map[string]string{
		"extra.conf": "SecRule ARGS \"@inspectFile /bin/true\" \"id:9,phase:1,pass,nolog\"\n",
	}}
	v := &IncludeV1Alpha1{Client: webhookClient(t, cm)}
	if _, err := v.ValidateCreate(t.Context(), inc); err == nil {
		t.Fatal("disallowed configmap body was admitted")
	}
	cm.Data["extra.conf"] = "SecRule ARGS \"@rx sqlmap\" \"id:9,phase:1,deny,nolog\"\n"
	v = &IncludeV1Alpha1{Client: webhookClient(t, cm)}
	if _, err := v.ValidateCreate(t.Context(), inc); err != nil {
		t.Fatal(err)
	}
	missing := inc.DeepCopy()
	missing.Spec.ConfigMapRef.Name = "absent"
	if _, err := v.ValidateCreate(t.Context(), missing); err != nil {
		t.Fatal(err)
	}
}

func TestWAFPolicyAuditValidation(t *testing.T) {
	obj := &wafv1alpha1.WAFPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "default"},
		Spec: wafv1alpha1.WAFPolicySpec{
			TargetRefs: []gatewayv1.LocalPolicyTargetReference{{
				Group: "gateway.networking.k8s.io", Kind: "Gateway", Name: "eg",
			}},
			Logging: &wafv1alpha1.LoggingSpec{Audit: &wafv1alpha1.AuditSpec{Engine: "RelevantOnly", Parts: "AHZ"}},
		},
	}
	v := &WAFPolicyV1Alpha1{Client: webhookClient(t)}
	if _, err := v.ValidateCreate(t.Context(), obj); err != nil {
		t.Fatal(err)
	}
	bad := obj.DeepCopy()
	bad.Spec.Logging.Audit.Parts = "ABCIJ"
	if _, err := v.ValidateCreate(t.Context(), bad); err == nil {
		t.Fatal("sensitive audit parts were admitted")
	}
}

func TestWAFPolicyRequestBodyAccessExceptions(t *testing.T) {
	obj := &wafv1alpha1.WAFPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "immich", Namespace: "default"},
		Spec: wafv1alpha1.WAFPolicySpec{
			TargetRefs: []gatewayv1.LocalPolicyTargetReference{{
				Group: "gateway.networking.k8s.io", Kind: "HTTPRoute", Name: "immich",
			}},
			RequestBodyAccessExceptions: []wafv1alpha1.RequestBodyAccessException{{
				Reason: "Immich Android uploads exceed the Envoy buffer",
				Match: wafv1alpha1.ExclusionMatch{
					Paths:   []wafv1alpha1.ExclusionPath{{Exact: "/api/assets"}},
					Methods: []string{"POST"},
				},
			}},
		},
	}
	v := &WAFPolicyV1Alpha1{Client: webhookClient(t)}
	if _, err := v.ValidateCreate(t.Context(), obj); err != nil {
		t.Fatal(err)
	}
	empty := obj.DeepCopy()
	empty.Spec.RequestBodyAccessExceptions[0].Match = wafv1alpha1.ExclusionMatch{}
	if _, err := v.ValidateCreate(t.Context(), empty); err == nil {
		t.Fatal("empty match was admitted")
	}
	bad := obj.DeepCopy()
	bad.Spec.RequestBodyAccessExceptions[0].Match.Paths[0] = wafv1alpha1.ExclusionPath{Regex: "("}
	if _, err := v.ValidateCreate(t.Context(), bad); err == nil {
		t.Fatal("broken regex was admitted")
	}
}

func TestWAFPolicyRuleSetRefs(t *testing.T) {
	rule := readyWebhookRule("waf-security", "block-scanners", 910001)
	set := &wafv1alpha1.RuleSet{
		ObjectMeta: metav1.ObjectMeta{Name: "baseline", Namespace: "waf-security"},
		Spec: wafv1alpha1.RuleSetSpec{RuleRefs: []wafv1alpha1.ObjectRef{{
			Group: seclangv1alpha1.GroupName, Kind: seclangv1alpha1.KindSecRule, Name: "block-scanners",
		}}},
	}
	obj := &wafv1alpha1.WAFPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "immich", Namespace: "buttah-cloud-prod"},
		Spec: wafv1alpha1.WAFPolicySpec{
			TargetRefs: []gatewayv1.LocalPolicyTargetReference{{
				Group: "gateway.networking.k8s.io", Kind: "HTTPRoute", Name: "immich",
			}},
			RuleSetRefs: []wafv1alpha1.ObjectRef{{
				Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindRuleSet, Name: "baseline", Namespace: "waf-security",
			}},
		},
	}
	v := &WAFPolicyV1Alpha1{Client: webhookClient(t, rule, set)}
	if _, err := v.ValidateCreate(t.Context(), obj); err != nil {
		t.Fatalf("not-permitted cross-namespace ref is admitted: %v", err)
	}
	missingRemote := obj.DeepCopy()
	missingRemote.Spec.RuleSetRefs[0].Name = "does-not-exist"
	if _, err := v.ValidateCreate(t.Context(), missingRemote); err != nil {
		t.Fatalf("missing cross-namespace RuleSet is admitted: %v", err)
	}
	sameNS := obj.DeepCopy()
	sameNS.Namespace = "waf-security"
	sameNS.Spec.RuleSetRefs[0].Namespace = ""
	sameNS.Spec.RuleSetRefs[0].Name = "absent"
	if _, err := v.ValidateCreate(t.Context(), sameNS); err != nil {
		t.Fatalf("missing same-namespace RuleSet: %v", err)
	}
	opened := set.DeepCopy()
	opened.Spec.AllowedNamespaces.From = wafv1alpha1.NamespacesFromAll
	v.Client = webhookClient(t, rule, opened)
	if _, err := v.ValidateCreate(t.Context(), obj); err != nil {
		t.Fatal(err)
	}

	crs := &wafv1alpha1.CRS{
		ObjectMeta: metav1.ObjectMeta{Name: "crs-pl4-media", Namespace: "waf-security"},
		Spec:       wafv1alpha1.CRSSpec{Paranoia: 4},
	}
	withCRS := set.DeepCopy()
	withCRS.Spec.RuleRefs = append(withCRS.Spec.RuleRefs, wafv1alpha1.ObjectRef{
		Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindCRS, Name: "crs-pl4-media",
	})
	both := obj.DeepCopy()
	both.Namespace = "waf-security"
	both.Spec.RuleSetRefs[0].Namespace = ""
	v.Client = webhookClient(t, rule, withCRS, crs)
	if _, err := v.ValidateCreate(t.Context(), both); err != nil {
		t.Fatalf("one CRS object: %v", err)
	}
	second := crs.DeepCopy()
	second.Name = "other"
	withTwo := withCRS.DeepCopy()
	withTwo.Spec.RuleRefs = append(withTwo.Spec.RuleRefs, wafv1alpha1.ObjectRef{
		Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindCRS, Name: "other",
	})
	tie := both.DeepCopy()
	tie.Name = "tie"
	v.Client = webhookClient(t, rule, withTwo, crs, second)
	_, err := v.ValidateCreate(t.Context(), tie)
	if err == nil || !strings.Contains(err.Error(), resolve.ReasonCRSConflict) {
		t.Fatalf("two CRS objects at one level: %v", err)
	}
}

func TestWAFPolicyAdmitsMissingSameNamespaceObjects(t *testing.T) {
	const ns = "app"
	policy := func(set string) *wafv1alpha1.WAFPolicy {
		return &wafv1alpha1.WAFPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: ns},
			Spec: wafv1alpha1.WAFPolicySpec{RuleSetRefs: []wafv1alpha1.ObjectRef{{
				Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindRuleSet, Name: set,
			}}},
		}
	}
	setNaming := func(ref wafv1alpha1.ObjectRef) *wafv1alpha1.RuleSet {
		return &wafv1alpha1.RuleSet{
			ObjectMeta: metav1.ObjectMeta{Name: "local", Namespace: ns},
			Spec:       wafv1alpha1.RuleSetSpec{RuleRefs: []wafv1alpha1.ObjectRef{ref}},
		}
	}
	admit := func(t *testing.T, c client.Client) {
		t.Helper()
		if _, err := (&WAFPolicyV1Alpha1{Client: c}).ValidateCreate(t.Context(), policy("local")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := (&WAFPolicyV1Alpha1{Client: webhookClient(t)}).ValidateCreate(t.Context(), policy("absent")); err != nil {
		t.Fatalf("missing RuleSet: %v", err)
	}
	for _, ref := range []wafv1alpha1.ObjectRef{
		{Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindRuleSet, Name: "child"},
		{Group: seclangv1alpha1.GroupName, Kind: seclangv1alpha1.KindSecRule, Name: "block"},
		{Group: seclangv1alpha1.GroupName, Kind: seclangv1alpha1.KindSecAction, Name: "score"},
		{Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindInclude, Name: "extra"},
		{Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindCRS, Name: "crs"},
		{Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindExclusion, Name: "drop"},
		{Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindCrowdSecCollection, Name: "vpatch"},
	} {
		t.Run(ref.Kind, func(t *testing.T) {
			admit(t, webhookClient(t, setNaming(ref)))
		})
	}

	notReady := readyWebhookRule(ns, "block", 1)
	notReady.Status.Conditions = nil
	admit(t, webhookClient(t, notReady, setNaming(wafv1alpha1.ObjectRef{
		Group: seclangv1alpha1.GroupName, Kind: seclangv1alpha1.KindSecRule, Name: "block",
	})))

	inc := &wafv1alpha1.Include{
		ObjectMeta: metav1.ObjectMeta{Name: "extra", Namespace: ns},
		Spec:       wafv1alpha1.IncludeSpec{ConfigMapRef: &wafv1alpha1.ConfigMapKeyRef{Name: "rules", Key: "extra.conf"}},
	}
	apimeta.SetStatusCondition(&inc.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Compiled"})
	admit(t, webhookClient(t, inc, setNaming(wafv1alpha1.ObjectRef{
		Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindInclude, Name: "extra",
	})))

	rule := readyWebhookRule(ns, "block", 7)
	dup := setNaming(wafv1alpha1.ObjectRef{Group: seclangv1alpha1.GroupName, Kind: seclangv1alpha1.KindSecRule, Name: "block"})
	dup.Spec.RuleRefs = append(dup.Spec.RuleRefs, dup.Spec.RuleRefs[0])
	_, err := (&WAFPolicyV1Alpha1{Client: webhookClient(t, rule, dup)}).ValidateCreate(t.Context(), policy("local"))
	if err == nil || !strings.Contains(err.Error(), resolve.ReasonDuplicate) {
		t.Fatalf("duplicate object: %v", err)
	}
	left := readyWebhookRule(ns, "left", 7)
	right := readyWebhookRule(ns, "right", 7)
	ids := &wafv1alpha1.RuleSet{
		ObjectMeta: metav1.ObjectMeta{Name: "local", Namespace: ns},
		Spec: wafv1alpha1.RuleSetSpec{RuleRefs: []wafv1alpha1.ObjectRef{
			{Group: seclangv1alpha1.GroupName, Kind: seclangv1alpha1.KindSecRule, Name: "left"},
			{Group: seclangv1alpha1.GroupName, Kind: seclangv1alpha1.KindSecRule, Name: "right"},
		}},
	}
	_, err = (&WAFPolicyV1Alpha1{Client: webhookClient(t, left, right, ids)}).ValidateCreate(t.Context(), policy("local"))
	if err == nil || !strings.Contains(err.Error(), resolve.ReasonDuplicateID) {
		t.Fatalf("duplicate id: %v", err)
	}
	loop := &wafv1alpha1.RuleSet{
		ObjectMeta: metav1.ObjectMeta{Name: "local", Namespace: ns},
		Spec: wafv1alpha1.RuleSetSpec{RuleRefs: []wafv1alpha1.ObjectRef{{
			Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindRuleSet, Name: "local",
		}}},
	}
	_, err = (&WAFPolicyV1Alpha1{Client: webhookClient(t, loop)}).ValidateCreate(t.Context(), policy("local"))
	if err == nil || !strings.Contains(err.Error(), resolve.ReasonCycle) {
		t.Fatalf("cycle: %v", err)
	}
}

func TestCrossNamespaceAdmissionDoesNotRevealExistence(t *testing.T) {
	const marker = "present-marker"
	remote := &wafv1alpha1.RuleSet{
		ObjectMeta: metav1.ObjectMeta{
			Name: "shared", Namespace: "other",
			Annotations: map[string]string{"kubewaf.io/existence": marker},
		},
	}
	policy := &wafv1alpha1.WAFPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "app"},
		Spec: wafv1alpha1.WAFPolicySpec{RuleSetRefs: []wafv1alpha1.ObjectRef{{
			Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindRuleSet, Name: "shared", Namespace: "other",
		}}},
	}
	v := &WAFPolicyV1Alpha1{Client: webhookClient(t, remote)}
	if _, err := v.ValidateCreate(t.Context(), policy); err != nil {
		t.Fatalf("denied cross-namespace ref: %v", err)
	}
	absent := policy.DeepCopy()
	absent.Spec.RuleSetRefs[0].Name = "does-not-exist"
	if _, err := v.ValidateCreate(t.Context(), absent); err != nil {
		t.Fatalf("missing cross-namespace ref: %v", err)
	}

	local := &wafv1alpha1.RuleSet{
		ObjectMeta: metav1.ObjectMeta{Name: "local", Namespace: "app"},
		Spec: wafv1alpha1.RuleSetSpec{RuleRefs: []wafv1alpha1.ObjectRef{{
			Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindRuleSet, Name: "shared", Namespace: "other",
		}}},
	}
	nested := &wafv1alpha1.WAFPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "app"},
		Spec: wafv1alpha1.WAFPolicySpec{RuleSetRefs: []wafv1alpha1.ObjectRef{{
			Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindRuleSet, Name: "local",
		}}},
	}
	_, missingErr := (&WAFPolicyV1Alpha1{Client: webhookClient(t, local)}).ValidateCreate(t.Context(), nested)
	_, deniedErr := (&WAFPolicyV1Alpha1{Client: webhookClient(t, local, remote)}).ValidateCreate(t.Context(), nested)
	if missingErr == nil || deniedErr == nil || missingErr.Error() != deniedErr.Error() {
		t.Fatalf("nested RuleSet missing %v denied %v", missingErr, deniedErr)
	}
	if strings.Contains(missingErr.Error(), marker) || strings.Contains(missingErr.Error(), "not found") || !strings.Contains(missingErr.Error(), resolve.ReasonRefNotPermitted) {
		t.Fatal(missingErr)
	}

	localRule := local.DeepCopy()
	localRule.Spec.RuleRefs = []wafv1alpha1.ObjectRef{{
		Group: seclangv1alpha1.GroupName, Kind: seclangv1alpha1.KindSecRule, Name: "block", Namespace: "other",
	}}
	rule := readyWebhookRule("other", "block", 9)
	rule.Annotations = map[string]string{"kubewaf.io/existence": marker}
	_, missingRule := (&WAFPolicyV1Alpha1{Client: webhookClient(t, localRule)}).ValidateCreate(t.Context(), nested)
	_, deniedRule := (&WAFPolicyV1Alpha1{Client: webhookClient(t, localRule, rule)}).ValidateCreate(t.Context(), nested)
	if missingRule == nil || deniedRule == nil || missingRule.Error() != deniedRule.Error() {
		t.Fatalf("nested SecRule missing %v denied %v", missingRule, deniedRule)
	}
	if strings.Contains(missingRule.Error(), marker) || strings.Contains(missingRule.Error(), "not found") {
		t.Fatal(missingRule)
	}

	inc := &wafv1alpha1.Include{
		ObjectMeta: metav1.ObjectMeta{Name: "extra", Namespace: "other"},
		Spec: wafv1alpha1.IncludeSpec{
			AllowedNamespaces: wafv1alpha1.AllowedNamespaces{From: wafv1alpha1.NamespacesFromAll},
			ConfigMapRef:      &wafv1alpha1.ConfigMapKeyRef{Name: "rules", Key: "extra.conf"},
		},
	}
	apimeta.SetStatusCondition(&inc.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Compiled"})
	localInc := local.DeepCopy()
	localInc.Spec.RuleRefs = []wafv1alpha1.ObjectRef{{
		Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindInclude, Name: "extra", Namespace: "other",
	}}
	_, incErr := (&WAFPolicyV1Alpha1{Client: webhookClient(t, localInc, inc)}).ValidateCreate(t.Context(), nested)
	if incErr == nil || !strings.Contains(incErr.Error(), resolve.ReasonNotFound) || strings.Contains(incErr.Error(), resolve.ReasonRefNotPermitted) {
		t.Fatalf("include configmap: %v", incErr)
	}
}

func readyWebhookRule(namespace, name string, id int) *seclangv1alpha1.SecRule {
	rule := &seclangv1alpha1.SecRule{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec: seclangv1alpha1.SecRuleSpec{
			Metadata: seclangv1alpha1.Metadata{ID: id, Phase: 1},
			Chain: []seclangv1alpha1.ChainLink{{
				Targets:  []seclangv1alpha1.Target{{Name: seclangv1alpha1.REQUEST_URI}},
				Operator: seclangv1alpha1.Operator{Name: seclangv1alpha1.Rx, Value: "x"},
				Actions:  &seclangv1alpha1.Actions{Disruptive: &seclangv1alpha1.DisruptiveAction{Type: seclangv1alpha1.Deny}},
			}},
		},
	}
	apimeta.SetStatusCondition(&rule.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Compiled"})
	return rule
}

func webhookClient(t *testing.T, objs ...client.Object) client.Client {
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
	if err := gatewayv1.Install(s); err != nil {
		t.Fatal(err)
	}
	return fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).Build()
}
