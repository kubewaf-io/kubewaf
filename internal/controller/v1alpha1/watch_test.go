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

	"github.com/kubewaf-io/kubewaf/internal/compile"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestSharedConfigMapWatchIsTheProxyNamespace(t *testing.T) {
	r := &SecLangPolicyReconciler{ProxyNamespace: "envoy-gateway-system"}
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		Name: compile.ConfigMapName, Namespace: "other",
	}}
	if got := r.requestsForConfigMap(context.Background(), cm); len(got) != 0 {
		t.Fatalf("other namespace: %+v", got)
	}
}
