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

package chartv1alpha1

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

func TestWAFPolicyAuditSchema(t *testing.T) {
	assets := os.Getenv("KUBEBUILDER_ASSETS")
	if assets == "" {
		t.Skip("KUBEBUILDER_ASSETS is unset")
	}
	dir, err := filepath.Abs(filepath.Join("..", "..", "config"))
	if err != nil {
		t.Fatal(err)
	}
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join(dir, "crd", "v1alpha1")},
		ErrorIfCRDPathMissing: true,
		BinaryAssetsDirectory: assets,
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Create(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default"}}); err != nil && !strings.Contains(err.Error(), "already exists") {
		t.Fatal(err)
	}

	valid := wafPolicyObject("audit-ok", map[string]any{
		"logging": map[string]any{
			"audit": map[string]any{"engine": "RelevantOnly", "parts": "AHKZ"},
		},
		"metrics": map[string]any{"ruleMatches": true, "matchedRulesMetadata": true},
	})
	if err := c.Create(context.Background(), valid); err != nil {
		t.Fatal(err)
	}

	for _, engine := range []string{"Off", "RelevantOnly", "On"} {
		obj := wafPolicyObject("engine-"+strings.ToLower(engine), map[string]any{
			"logging": map[string]any{"audit": map[string]any{"engine": engine}},
		})
		if err := c.Create(context.Background(), obj); err != nil {
			t.Fatalf("engine %s: %v", engine, err)
		}
	}

	rejects := []struct {
		name string
		spec map[string]any
	}{
		{"engine", map[string]any{"logging": map[string]any{"audit": map[string]any{"engine": "Always"}}}},
		{"parts-b", map[string]any{"logging": map[string]any{"audit": map[string]any{"engine": "On", "parts": "B"}}}},
		{"parts-c", map[string]any{"logging": map[string]any{"audit": map[string]any{"engine": "On", "parts": "C"}}}},
		{"parts-d", map[string]any{"logging": map[string]any{"audit": map[string]any{"engine": "On", "parts": "D"}}}},
		{"parts-e", map[string]any{"logging": map[string]any{"audit": map[string]any{"engine": "On", "parts": "E"}}}},
		{"parts-f", map[string]any{"logging": map[string]any{"audit": map[string]any{"engine": "On", "parts": "F"}}}},
		{"parts-g", map[string]any{"logging": map[string]any{"audit": map[string]any{"engine": "On", "parts": "G"}}}},
		{"parts-i", map[string]any{"logging": map[string]any{"audit": map[string]any{"engine": "On", "parts": "I"}}}},
		{"parts-j", map[string]any{"logging": map[string]any{"audit": map[string]any{"engine": "On", "parts": "J"}}}},
		{"parts-unknown", map[string]any{"logging": map[string]any{"audit": map[string]any{"engine": "On", "parts": "AHQ"}}}},
		{"parts-lower", map[string]any{"logging": map[string]any{"audit": map[string]any{"engine": "On", "parts": "ahz"}}}},
	}
	for _, tc := range rejects {
		obj := wafPolicyObject("bad-"+tc.name, tc.spec)
		if err := c.Create(context.Background(), obj); err == nil {
			t.Fatalf("%s was admitted", tc.name)
		}
	}
}

func wafPolicyObject(name string, extra map[string]any) *unstructured.Unstructured {
	spec := map[string]any{
		"targetRefs": []any{map[string]any{
			"group": "gateway.networking.k8s.io",
			"kind":  "Gateway",
			"name":  "eg",
		}},
	}
	for k, v := range extra {
		spec[k] = v
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "waf.kubewaf.io/v1alpha1",
		"kind":       "WAFPolicy",
		"metadata":   map[string]any{"name": name, "namespace": "default"},
		"spec":       spec,
	}}
}
