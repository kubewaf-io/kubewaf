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
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// TestSamplesApply validates every kubeWAF object under config/samples against
// the generated CRDs. Gateway API objects in those files are skipped.
func TestSamplesApply(t *testing.T) {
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
	root := filepath.Join(dir, "samples")
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".yaml") {
			return err
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		dec := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(body), 4096)
		for {
			u := &unstructured.Unstructured{}
			if err := dec.Decode(u); err != nil {
				if errors.Is(err, io.EOF) {
					return nil
				}
				t.Errorf("%s: %v", path, err)
				return nil
			}
			if u.Object == nil || u.GetAPIVersion() == "" {
				continue
			}
			gv, err := schema.ParseGroupVersion(u.GetAPIVersion())
			if err != nil {
				t.Errorf("%s: %v", path, err)
				continue
			}
			if gv.Group != "seclang.kubewaf.io" && gv.Group != "waf.kubewaf.io" {
				continue
			}
			ns := u.GetNamespace()
			if ns == "" {
				ns = "default"
				u.SetNamespace(ns)
			}
			if err := c.Create(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil && !strings.Contains(err.Error(), "already exists") {
				t.Errorf("namespace %s: %v", ns, err)
			}
			u.SetResourceVersion("")
			u.SetUID("")
			if err := c.Create(context.Background(), u); err != nil {
				t.Errorf("%s %s/%s: %v", path, u.GetKind(), u.GetNamespace(), err)
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}
