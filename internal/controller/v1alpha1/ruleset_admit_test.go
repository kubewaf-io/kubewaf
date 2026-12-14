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
	"crypto/tls"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	egv1a1 "github.com/envoyproxy/gateway/api/v1alpha1"
	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	"github.com/kubewaf-io/kubewaf/internal/provider/envoygateway"
	"github.com/kubewaf-io/kubewaf/internal/provider/registry"
	"github.com/kubewaf-io/kubewaf/internal/resolve"
	kubewafwebhook "github.com/kubewaf-io/kubewaf/internal/webhook"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// TestWAFPolicyBeforeRuleSetBecomesReady is the Flux dry-run order: the
// WAFPolicy is admitted while its RuleSet is absent, then the RuleSet watch
// requeues the policy and it becomes Ready.
func TestWAFPolicyBeforeRuleSetBecomesReady(t *testing.T) {
	assets := os.Getenv("KUBEBUILDER_ASSETS")
	if assets == "" {
		t.Skip("KUBEBUILDER_ASSETS is unset")
	}
	ctrl.SetLogger(zap.New(zap.WriteTo(io.Discard)))
	ctx := t.Context()

	none := admissionv1.SideEffectClassNone
	fail := admissionv1.Fail
	scope := admissionv1.NamespacedScope
	hookPath := "validate-waf-kubewaf-io-v1alpha1-wafpolicy"
	env := &envtest.Environment{
		CRDDirectoryPaths:     admissionCRDs(t),
		ErrorIfCRDPathMissing: true,
		BinaryAssetsDirectory: assets,
		WebhookInstallOptions: envtest.WebhookInstallOptions{
			ValidatingWebhooks: []*admissionv1.ValidatingWebhookConfiguration{{
				ObjectMeta: metav1.ObjectMeta{Name: "kubewaf-validating"},
				Webhooks: []admissionv1.ValidatingWebhook{{
					Name:                    "v1a1wafpolicy.kubewaf.io",
					SideEffects:             &none,
					FailurePolicy:           &fail,
					AdmissionReviewVersions: []string{"v1"},
					ClientConfig: admissionv1.WebhookClientConfig{
						Service: &admissionv1.ServiceReference{
							Namespace: "default",
							Name:      "webhook",
							Path:      &hookPath,
						},
					},
					Rules: []admissionv1.RuleWithOperations{{
						Operations: []admissionv1.OperationType{admissionv1.Create, admissionv1.Update},
						Rule: admissionv1.Rule{
							APIGroups:   []string{wafv1alpha1.GroupName},
							APIVersions: []string{"v1alpha1"},
							Resources:   []string{"wafpolicies"},
							Scope:       &scope,
						},
					}},
				}},
			}},
		},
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
	if err := direct.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "envoy-gateway-system"}}); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatal(err)
	}
	gw := platformGateway()
	gw.Spec.Listeners = []gatewayv1.Listener{{
		Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType,
	}}
	if err := direct.Create(ctx, gw); err != nil {
		t.Fatal(err)
	}
	if err := direct.Create(ctx, platformProxy()); err != nil {
		t.Fatal(err)
	}

	skipName := true
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:     scheme,
		Controller: config.Controller{SkipNameValidation: &skipName},
		WebhookServer: webhook.NewServer(webhook.Options{
			Host:    env.WebhookInstallOptions.LocalServingHost,
			Port:    env.WebhookInstallOptions.LocalServingPort,
			CertDir: env.WebhookInstallOptions.LocalServingCertDir,
			TLSOpts: []func(*tls.Config){func(*tls.Config) {}},
		}),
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
	if err := kubewafwebhook.SetupV1Alpha1(mgr); err != nil {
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

	loop := &wafv1alpha1.RuleSet{
		ObjectMeta: metav1.ObjectMeta{Name: "loop", Namespace: "default"},
		Spec: wafv1alpha1.RuleSetSpec{RuleRefs: []wafv1alpha1.ObjectRef{{
			Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindRuleSet, Name: "loop",
		}}},
	}
	if err := createWhenWebhookReady(t, direct, loop); err != nil {
		t.Fatal(err)
	}
	waitCached(t, mgr.GetClient(), types.NamespacedName{Namespace: "default", Name: "loop"}, &wafv1alpha1.RuleSet{})
	cycle := edgePolicy("cycle", "loop")
	if err := createWhenWebhookReady(t, direct, cycle); err == nil || !strings.Contains(err.Error(), resolve.ReasonCycle) {
		t.Fatalf("webhook did not reject the cycle: %v", err)
	}

	// Flux server-side dry-runs each object before storing any of them.
	if err := createWhenWebhookReady(t, direct, edgePolicy("edge", "baseline"), client.DryRunAll); err != nil {
		t.Fatalf("dry-run WAFPolicy: %v", err)
	}
	if err := createWhenWebhookReady(t, direct, baselineSet(), client.DryRunAll); err != nil {
		t.Fatalf("dry-run RuleSet: %v", err)
	}
	if err := createWhenWebhookReady(t, direct, edgePolicy("edge", "baseline")); err != nil {
		t.Fatalf("create WAFPolicy before RuleSet: %v", err)
	}
	key := types.NamespacedName{Namespace: "default", Name: "edge"}
	waitRules(t, direct, key, metav1.ConditionFalse, resolve.ReasonNotFound)

	rule := blockRule()
	if err := direct.Create(ctx, rule); err != nil {
		t.Fatal(err)
	}
	meta.SetStatusCondition(&rule.Status.Conditions, metav1.Condition{
		Type: conditionReady, Status: metav1.ConditionTrue, Reason: reasonCompiled, Message: "compiled",
	})
	if err := direct.Status().Update(ctx, rule); err != nil {
		t.Fatal(err)
	}
	waitCachedReady(t, mgr.GetClient(), types.NamespacedName{Namespace: "default", Name: "block"})
	if err := createWhenWebhookReady(t, direct, baselineSet()); err != nil {
		t.Fatal(err)
	}
	waitRules(t, direct, key, metav1.ConditionTrue, reasonReady)
	markExtensionAccepted(t, direct, "default", envoygateway.ExtensionName(wafv1alpha1.ObjectName("edge")))
	waitCond(t, direct, key, conditionReady, metav1.ConditionTrue, reasonReady)
}

func edgePolicy(name, set string) *wafv1alpha1.WAFPolicy {
	return &wafv1alpha1.WAFPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: wafv1alpha1.WAFPolicySpec{
			TargetRefs: []gatewayv1.LocalPolicyTargetReference{{
				Group: gatewayv1.GroupName, Kind: "Gateway", Name: "eg",
			}},
			Mode: "Blocking",
			RuleSetRefs: []wafv1alpha1.ObjectRef{{
				Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindRuleSet, Name: set,
			}},
		},
	}
}

func baselineSet() *wafv1alpha1.RuleSet {
	return &wafv1alpha1.RuleSet{
		ObjectMeta: metav1.ObjectMeta{Name: "baseline", Namespace: "default"},
		Spec: wafv1alpha1.RuleSetSpec{RuleRefs: []wafv1alpha1.ObjectRef{{
			Group: seclangv1alpha1.GroupName, Kind: seclangv1alpha1.KindSecRule, Name: "block",
		}}},
	}
}

func blockRule() *seclangv1alpha1.SecRule {
	return &seclangv1alpha1.SecRule{
		ObjectMeta: metav1.ObjectMeta{Name: "block", Namespace: "default"},
		Spec: seclangv1alpha1.SecRuleSpec{
			Metadata: seclangv1alpha1.Metadata{ID: 100001, Phase: 1},
			Chain: []seclangv1alpha1.ChainLink{{
				Targets:  []seclangv1alpha1.Target{{Name: seclangv1alpha1.REQUEST_URI}},
				Operator: seclangv1alpha1.Operator{Name: seclangv1alpha1.Rx, Value: "sqlmap"},
				Actions:  &seclangv1alpha1.Actions{Disruptive: &seclangv1alpha1.DisruptiveAction{Type: seclangv1alpha1.Deny}},
			}},
		},
	}
}

func createWhenWebhookReady(t *testing.T, c client.Client, obj client.Object, opts ...client.CreateOption) error {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		err := c.Create(context.Background(), obj.DeepCopyObject().(client.Object), opts...)
		if err == nil || apierrors.IsAlreadyExists(err) || apierrors.IsInvalid(err) {
			if apierrors.IsAlreadyExists(err) {
				return nil
			}
			return err
		}
		last = err
		time.Sleep(200 * time.Millisecond)
	}
	if last == nil {
		last = fmt.Errorf("create timed out")
	}
	return last
}

func waitCachedReady(t *testing.T, c client.Client, key types.NamespacedName) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	var last string
	for time.Now().Before(deadline) {
		rule := &seclangv1alpha1.SecRule{}
		err := c.Get(context.Background(), key, rule)
		if err == nil && meta.IsStatusConditionTrue(rule.Status.Conditions, conditionReady) {
			return
		}
		if err != nil {
			last = err.Error()
		} else {
			last = "not ready"
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("cache %s: %s", key, last)
}

func waitCached(t *testing.T, c client.Client, key types.NamespacedName, obj client.Object) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		err := c.Get(context.Background(), key, obj)
		if err == nil {
			return
		}
		last = err
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("cache %s: %v", key, last)
}

func waitCond(t *testing.T, c client.Client, key types.NamespacedName, condType string, status metav1.ConditionStatus, reason string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	var last string
	for time.Now().Before(deadline) {
		got := &wafv1alpha1.WAFPolicy{}
		if err := c.Get(context.Background(), key, got); err == nil {
			cond := meta.FindStatusCondition(got.Status.Conditions, condType)
			if cond != nil && cond.Status == status && cond.Reason == reason {
				return
			}
			if cond != nil {
				last = condType + " " + string(cond.Status) + "/" + cond.Reason + " " + cond.Message
			} else {
				last = "no " + condType
			}
		} else {
			last = err.Error()
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("%s want %s/%s, last %q", condType, status, reason, last)
}

func markExtensionAccepted(t *testing.T, c client.Client, namespace, name string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	var last error
	group := gatewayv1.Group(gatewayv1.GroupName)
	kind := gatewayv1.Kind("Gateway")
	for time.Now().Before(deadline) {
		ext := &egv1a1.EnvoyExtensionPolicy{}
		err := c.Get(context.Background(), types.NamespacedName{Namespace: namespace, Name: name}, ext)
		if err != nil {
			last = err
			time.Sleep(200 * time.Millisecond)
			continue
		}
		ext.Status.Ancestors = []gatewayv1.PolicyAncestorStatus{{
			AncestorRef: gatewayv1.ParentReference{
				Group: &group, Kind: &kind, Name: "eg",
			},
			ControllerName: "gateway.envoyproxy.io/gatewayclass-controller",
			Conditions: []metav1.Condition{{
				Type:               string(gatewayv1.PolicyConditionAccepted),
				Status:             metav1.ConditionTrue,
				Reason:             "Accepted",
				Message:            "accepted",
				LastTransitionTime: metav1.Now(),
			}},
		}}
		if err := c.Status().Update(context.Background(), ext); err != nil {
			last = err
			time.Sleep(200 * time.Millisecond)
			continue
		}
		return
	}
	t.Fatalf("extension policy %s: %v", name, last)
}

func admissionCRDs(t *testing.T) []string {
	t.Helper()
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
	return []string{filepath.Join(repo, "config", "crd", "v1alpha1"), crdDir}
}
