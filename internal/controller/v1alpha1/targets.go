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

	"github.com/kubewaf-io/kubewaf/internal/provider"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func overlap(a, b []gatewayv1.LocalPolicyTargetReference) bool {
	for _, left := range a {
		for _, right := range b {
			if left.Name == right.Name && left.Kind == right.Kind && left.Group == right.Group {
				return true
			}
		}
	}
	return false
}

func gatewaysFor(ctx context.Context, c client.Client, namespace string, refs []gatewayv1.LocalPolicyTargetReference) ([]provider.GatewayRef, string, string, error) {
	var out []provider.GatewayRef
	for _, ref := range refs {
		switch ref.Kind {
		case "Gateway":
			out = append(out, provider.GatewayRef{Namespace: namespace, Name: string(ref.Name)})
		case "HTTPRoute":
			route := &gatewayv1.HTTPRoute{}
			if err := c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: string(ref.Name)}, route); err != nil {
				if apierrors.IsNotFound(err) {
					return nil, reasonNotFound, fmt.Sprintf("HTTPRoute %s not found", ref.Name), nil
				}
				return nil, "", "", err
			}
			gw, reason, message := parentGateway(route, namespace)
			if reason != "" {
				return nil, reason, message, nil
			}
			out = append(out, gw)
		default:
			return nil, reasonNotFound, fmt.Sprintf("unsupported target kind %s", ref.Kind), nil
		}
	}
	return out, "", "", nil
}

func parentGateway(route *gatewayv1.HTTPRoute, namespace string) (provider.GatewayRef, string, string) {
	var parents []provider.GatewayRef
	for _, p := range route.Spec.ParentRefs {
		kind := "Gateway"
		if p.Kind != nil && *p.Kind != "" {
			kind = string(*p.Kind)
		}
		if kind != "Gateway" {
			continue
		}
		ns := namespace
		if p.Namespace != nil && *p.Namespace != "" && string(*p.Namespace) != namespace {
			return provider.GatewayRef{}, reasonMultipleParents, "HTTPRoute parent Gateway must be in the same namespace"
		}
		parents = append(parents, provider.GatewayRef{Namespace: ns, Name: string(p.Name)})
	}
	if len(parents) == 0 {
		return provider.GatewayRef{}, reasonNotFound, "HTTPRoute has no Gateway parent"
	}
	if len(parents) > 1 {
		return provider.GatewayRef{}, reasonMultipleParents, "HTTPRoute has more than one parent Gateway"
	}
	return parents[0], "", ""
}
