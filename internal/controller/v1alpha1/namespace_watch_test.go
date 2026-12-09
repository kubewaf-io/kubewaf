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
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	egv1a1 "github.com/envoyproxy/gateway/api/v1alpha1"
	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	"github.com/kubewaf-io/kubewaf/internal/provider/registry"
	"github.com/kubewaf-io/kubewaf/internal/resolve"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func TestNamespaceLabelChangeRequeuesWAFPolicy(t *testing.T) {
	assets := os.Getenv("KUBEBUILDER_ASSETS")
	if assets == "" {
		t.Skip("KUBEBUILDER_ASSETS is unset")
	}
	ctrl.SetLogger(zap.New(zap.WriteTo(io.Discard)))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	crdDir := t.TempDir()
	gw := filepath.Join(moduleDir(t, "sigs.k8s.io/gateway-api"), "config", "crd", "standard")
	eg := filepath.Join(moduleDir(t, "github.com/envoyproxy/gateway"), "charts", "gateway-helm", "charts", "crds", "crds", "generated")
	for _, name := range []string{
		"gateway.networking.k8s.io_gateways.yaml",
		"gateway.networking.k8s.io_gatewayclasses.yaml",
		"gateway.networking.k8s.io_httproutes.yaml",
	} {
		copyFile(t, filepath.Join(gw, name), filepath.Join(crdDir, name))
	}
	for _, name := range []string{
		"gateway.envoyproxy.io_envoyextensionpolicies.yaml",
		"gateway.envoyproxy.io_envoyproxies.yaml",
		"gateway.envoyproxy.io_backendtrafficpolicies.yaml",
	} {
		copyFile(t, filepath.Join(eg, name), filepath.Join(crdDir, name))
	}
	repo := filepath.Join("..", "..", "..")
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join(repo, "config", "crd", "v1alpha1"), crdDir},
		ErrorIfCRDPathMissing: true,
		BinaryAssetsDirectory: assets,
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = env.Stop() })

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme, seclangv1alpha1.AddToScheme, wafv1alpha1.AddToScheme, egv1a1.AddToScheme, gatewayv1.Install,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	direct, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	for _, ns := range []string{"app", "shared"} {
		if err := direct.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
	}
	bad := &wafv1alpha1.RuleSet{
		ObjectMeta: metav1.ObjectMeta{Name: "bad", Namespace: "shared"},
		Spec: wafv1alpha1.RuleSetSpec{
			AllowedNamespaces: wafv1alpha1.AllowedNamespaces{
				From:     wafv1alpha1.NamespacesFromAll,
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"team": "app"}},
			},
			RuleRefs: []wafv1alpha1.ObjectRef{{
				Group: seclangv1alpha1.GroupName, Kind: seclangv1alpha1.KindSecRule, Name: "block",
			}},
		},
	}
	if err := direct.Create(ctx, bad); err == nil || !strings.Contains(err.Error(), "selector") {
		t.Fatalf("invalid allowedNamespaces: %v", err)
	}
	missingSel := bad.DeepCopy()
	missingSel.Name = "missing-selector"
	missingSel.Spec.AllowedNamespaces = wafv1alpha1.AllowedNamespaces{From: wafv1alpha1.NamespacesFromSelector}
	if err := direct.Create(ctx, missingSel); err == nil || !strings.Contains(err.Error(), "selector") {
		t.Fatalf("selector required: %v", err)
	}

	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := &WAFPolicyReconciler{
		Client: mgr.GetClient(), Scheme: scheme, Registry: registry.New("envoy-gateway-system"),
		ProxyNamespace: "envoy-gateway-system",
	}
	if err := rec.SetupWithManager(mgr); err != nil {
		t.Fatal(err)
	}
	go func() {
		if err := mgr.Start(ctx); err != nil {
			t.Errorf("manager: %v", err)
		}
	}()
	if !mgr.GetCache().WaitForCacheSync(ctx) {
		t.Fatal("cache did not sync")
	}

	rule := &seclangv1alpha1.SecRule{
		ObjectMeta: metav1.ObjectMeta{Name: "block", Namespace: "shared"},
		Spec: seclangv1alpha1.SecRuleSpec{
			Metadata: seclangv1alpha1.Metadata{ID: 100001, Phase: 1},
			Chain: []seclangv1alpha1.ChainLink{{
				Targets:  []seclangv1alpha1.Target{{Name: seclangv1alpha1.REQUEST_URI}},
				Operator: seclangv1alpha1.Operator{Name: seclangv1alpha1.Rx, Value: "sqlmap"},
				Actions:  &seclangv1alpha1.Actions{Disruptive: &seclangv1alpha1.DisruptiveAction{Type: seclangv1alpha1.Deny}},
			}},
		},
	}
	if err := direct.Create(ctx, rule); err != nil {
		t.Fatal(err)
	}
	rule.Status.SecLang = "SecRule REQUEST_URI \"@rx sqlmap\" \"id:100001,phase:1,deny\""
	meta.SetStatusCondition(&rule.Status.Conditions, metav1.Condition{
		Type: conditionReady, Status: metav1.ConditionTrue, Reason: reasonCompiled,
	})
	if err := direct.Status().Update(ctx, rule); err != nil {
		t.Fatal(err)
	}
	set := &wafv1alpha1.RuleSet{
		ObjectMeta: metav1.ObjectMeta{Name: "baseline", Namespace: "shared"},
		Spec: wafv1alpha1.RuleSetSpec{
			AllowedNamespaces: wafv1alpha1.AllowedNamespaces{
				From:     wafv1alpha1.NamespacesFromSelector,
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"team": "app"}},
			},
			RuleRefs: []wafv1alpha1.ObjectRef{{
				Group: seclangv1alpha1.GroupName, Kind: seclangv1alpha1.KindSecRule, Name: "block",
			}},
		},
	}
	if err := direct.Create(ctx, set); err != nil {
		t.Fatal(err)
	}
	policy := &wafv1alpha1.WAFPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "app"},
		Spec: wafv1alpha1.WAFPolicySpec{
			TargetRefs: []gatewayv1.LocalPolicyTargetReference{{
				Group: gatewayv1.GroupName, Kind: "Gateway", Name: "eg",
			}},
			RuleSetRefs: []wafv1alpha1.ObjectRef{{
				Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindRuleSet, Name: "baseline", Namespace: "shared",
			}},
		},
	}
	if err := direct.Create(ctx, policy); err != nil {
		t.Fatal(err)
	}
	key := types.NamespacedName{Namespace: "app", Name: "edge"}
	denied := waitRules(t, direct, key, metav1.ConditionFalse, resolve.ReasonRefNotPermitted)
	if !strings.Contains(denied.Message, "RuleSet shared/baseline") {
		t.Fatal(denied.Message)
	}

	ns := &corev1.Namespace{}
	if err := direct.Get(ctx, types.NamespacedName{Name: "app"}, ns); err != nil {
		t.Fatal(err)
	}
	if ns.Labels == nil {
		ns.Labels = map[string]string{}
	}
	ns.Labels["team"] = "app"
	if err := direct.Update(ctx, ns); err != nil {
		t.Fatal(err)
	}
	waitRules(t, direct, key, metav1.ConditionTrue, reasonReady)

	if err := direct.Get(ctx, types.NamespacedName{Name: "app"}, ns); err != nil {
		t.Fatal(err)
	}
	delete(ns.Labels, "team")
	if err := direct.Update(ctx, ns); err != nil {
		t.Fatal(err)
	}
	revoked := waitRules(t, direct, key, metav1.ConditionFalse, resolve.ReasonRefNotPermitted)
	if !strings.Contains(revoked.Message, "RuleSet shared/baseline") {
		t.Fatal(revoked.Message)
	}
}

func waitRules(t *testing.T, c client.Client, key types.NamespacedName, status metav1.ConditionStatus, reason string) *metav1.Condition {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	var last string
	for time.Now().Before(deadline) {
		got := &wafv1alpha1.WAFPolicy{}
		if err := c.Get(context.Background(), key, got); err == nil {
			cond := meta.FindStatusCondition(got.Status.Conditions, conditionRulesResolved)
			if cond != nil {
				last = string(cond.Status) + "/" + cond.Reason + " " + cond.Message
				if cond.Status == status && cond.Reason == reason {
					return cond
				}
			} else {
				last = fmt.Sprintf("no condition finalizers=%v", got.Finalizers)
			}
		} else {
			last = err.Error()
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("RulesResolved want %s/%s, last %q", status, reason, last)
	return nil
}

func moduleDir(t *testing.T, module string) string {
	t.Helper()
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", module).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	body, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, body, 0o644); err != nil {
		t.Fatal(err)
	}
}
