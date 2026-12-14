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
	"testing"

	egv1a1 "github.com/envoyproxy/gateway/api/v1alpha1"
	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	"github.com/kubewaf-io/kubewaf/internal/compile"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func TestCrowdSecCollectionReconcile(t *testing.T) {
	col := &wafv1alpha1.CrowdSecCollection{
		ObjectMeta: metav1.ObjectMeta{Name: "vpatch", Namespace: "default"},
		Spec: wafv1alpha1.CrowdSecCollectionSpec{
			Name: "crowdsecurity/vpatch-test",
			AppsecRules: []wafv1alpha1.AppSecRule{{
				Name:        "crowdsecurity/vpatch-test",
				Description: "test",
				Rules: []wafv1alpha1.AppSecRuleItem{{
					Zones: []string{"URI"},
					Match: &wafv1alpha1.AppSecMatch{Type: "endsWith", Value: "/eval-stdin.php"},
				}},
			}},
		},
	}
	c := testClient(t, col)
	r := &CrowdSecCollectionReconciler{Client: c}
	if _, err := r.Reconcile(context.Background(), req("vpatch")); err != nil {
		t.Fatal(err)
	}
	got := &wafv1alpha1.CrowdSecCollection{}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: "default", Name: "vpatch"}, got); err != nil {
		t.Fatal(err)
	}
	if !meta.IsStatusConditionTrue(got.Status.Conditions, conditionReady) || got.Status.SecLang == "" || len(got.Status.RuleIDs) == 0 {
		t.Fatalf("status %+v", got.Status)
	}
	for _, id := range got.Status.RuleIDs {
		if id >= 980091 && id <= 980119 {
			t.Fatalf("reserved id %d", id)
		}
	}
	got.Spec.AppsecRules[0].SecLangFilesRules = []string{"crs-setup.conf"}
	if err := c.Update(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(context.Background(), req("vpatch")); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: "default", Name: "vpatch"}, got); err != nil {
		t.Fatal(err)
	}
	if meta.IsStatusConditionTrue(got.Status.Conditions, conditionReady) || got.Status.SecLang != "" {
		t.Fatalf("file rules stayed ready %+v", got.Status)
	}
}

func TestSecRuleSetsSecLang(t *testing.T) {
	rule := readyRule()
	rule.Status = seclangv1alpha1.SecLangStatus{}
	c := testClient(t, rule)
	r := &SecRuleReconciler{Client: c}
	if _, err := r.Reconcile(context.Background(), req("block-sqlmap")); err != nil {
		t.Fatal(err)
	}
	got := &seclangv1alpha1.SecRule{}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: "default", Name: "block-sqlmap"}, got); err != nil {
		t.Fatal(err)
	}
	if !meta.IsStatusConditionTrue(got.Status.Conditions, conditionReady) || got.Status.SecLang == "" {
		t.Fatalf("status %+v", got.Status)
	}
	got.Spec.Chain[0].Operator.Value = "("
	if err := c.Update(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(context.Background(), req("block-sqlmap")); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: "default", Name: "block-sqlmap"}, got); err != nil {
		t.Fatal(err)
	}
	if meta.IsStatusConditionTrue(got.Status.Conditions, conditionReady) || got.Status.SecLang != "" {
		t.Fatalf("invalid rule kept status %+v", got.Status)
	}
}

func TestIncludeReconcilerRejectsDisallowedBody(t *testing.T) {
	inc := &wafv1alpha1.Include{
		ObjectMeta: metav1.ObjectMeta{Name: "extra", Namespace: "default"},
		Spec:       wafv1alpha1.IncludeSpec{ConfigMapRef: &wafv1alpha1.ConfigMapKeyRef{Name: "rules", Key: "extra.conf"}},
	}
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "rules", Namespace: "default"}, Data: map[string]string{
		"extra.conf": "SecRule ARGS \"@inspectFile /bin/true\" \"id:9,phase:1,pass,nolog\"\n",
	}}
	c := testClient(t, inc, cm)
	r := &IncludeReconciler{Client: c}
	if _, err := r.Reconcile(context.Background(), req("extra")); err != nil {
		t.Fatal(err)
	}
	got := &wafv1alpha1.Include{}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: "default", Name: "extra"}, got); err != nil {
		t.Fatal(err)
	}
	if meta.IsStatusConditionTrue(got.Status.Conditions, conditionReady) {
		t.Fatalf("disallowed body stayed ready: %+v", got.Status)
	}
	if got := r.requestsForConfigMap(context.Background(), cm); len(got) != 1 || got[0].Name != "extra" {
		t.Fatalf("configmap watch: %+v", got)
	}
}

func req(name string) ctrl.Request {
	return ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "default", Name: name}}
}

func readyRule() *seclangv1alpha1.SecRule {
	rule := &seclangv1alpha1.SecRule{
		ObjectMeta: metav1.ObjectMeta{Name: "block-sqlmap", Namespace: "default"},
		Spec: seclangv1alpha1.SecRuleSpec{
			Metadata: seclangv1alpha1.Metadata{ID: 100001, Phase: 1},
			Chain: []seclangv1alpha1.ChainLink{{
				Targets:  []seclangv1alpha1.Target{{Name: seclangv1alpha1.REQUEST_URI}},
				Operator: seclangv1alpha1.Operator{Name: seclangv1alpha1.Rx, Value: "sqlmap"},
				Actions:  &seclangv1alpha1.Actions{Disruptive: &seclangv1alpha1.DisruptiveAction{Type: seclangv1alpha1.Deny}},
			}},
		},
	}
	rule.Status.SecLang = "compiled"
	meta.SetStatusCondition(&rule.Status.Conditions, metav1.Condition{Type: conditionReady, Status: metav1.ConditionTrue, Reason: reasonCompiled})
	return rule
}

func platformGateway() *gatewayv1.Gateway {
	return &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "eg", Namespace: "default"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "eg",
			Infrastructure: &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{
				Group: "gateway.envoyproxy.io", Kind: "EnvoyProxy", Name: "platform",
			}},
		},
	}
}

func platformProxy() *egv1a1.EnvoyProxy {
	optional := true
	return &egv1a1.EnvoyProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "platform", Namespace: "default"},
		Spec: egv1a1.EnvoyProxySpec{
			Provider: &egv1a1.EnvoyProxyProvider{
				Type: egv1a1.EnvoyProxyProviderTypeKubernetes,
				Kubernetes: &egv1a1.EnvoyProxyKubernetesProvider{EnvoyDeployment: &egv1a1.KubernetesDeploymentSpec{
					Pod: &egv1a1.KubernetesPodSpec{Volumes: []corev1.Volume{{
						Name: "kubewaf-seclang",
						VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
							LocalObjectReference: corev1.LocalObjectReference{Name: compile.ConfigMapName},
							Optional:             &optional,
						}},
					}}},
					Container: &egv1a1.KubernetesContainerSpec{VolumeMounts: []corev1.VolumeMount{{
						Name: "kubewaf-seclang", MountPath: compile.MountDir, ReadOnly: true,
					}}},
				}},
			},
			DynamicModules: []egv1a1.DynamicModuleEntry{{
				Name:   "composer",
				Source: egv1a1.DynamicModuleSource{Local: &egv1a1.LocalDynamicModuleSource{Path: "/etc/envoy/dynamic-modules/libcomposer.so"}},
			}},
		},
	}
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
	if err := gatewayv1.Install(s); err != nil {
		t.Fatal(err)
	}
	if err := egv1a1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := wafv1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return fake.NewClientBuilder().WithScheme(s).
		WithStatusSubresource(&seclangv1alpha1.SecRule{}, &seclangv1alpha1.SecAction{}, &wafv1alpha1.Include{}, &wafv1alpha1.WAFPolicy{}, &wafv1alpha1.Exclusion{}, &wafv1alpha1.CrowdSecCollection{}, &egv1a1.EnvoyExtensionPolicy{}, &egv1a1.BackendTrafficPolicy{}).
		WithObjects(objs...).
		Build()
}
