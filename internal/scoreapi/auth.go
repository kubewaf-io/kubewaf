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

package scoreapi

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// Gate checks a caller token. The score handler then reads with the operator identity.
type Gate interface {
	Allow(ctx context.Context, token, namespace string) (string, error)
}

// KubernetesGate reviews the token and the caller's access to one namespace.
type KubernetesGate struct {
	kc kubernetes.Interface
}

// NewKubernetesGate uses the operator config for token and access reviews.
func NewKubernetesGate(cfg *rest.Config) (*KubernetesGate, error) {
	kc, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &KubernetesGate{kc: kc}, nil
}

// Allow accepts a token whose user can get WAFPolicies in namespace.
// The returned name is the authenticated user, used only as a rate-limit key.
func (g *KubernetesGate) Allow(ctx context.Context, token, namespace string) (string, error) {
	review, err := g.kc.AuthenticationV1().TokenReviews().Create(ctx, &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{Token: token},
	}, metav1.CreateOptions{})
	if err != nil || review == nil || !review.Status.Authenticated || review.Status.User.Username == "" {
		return "", fmt.Errorf("denied")
	}
	user := review.Status.User
	access, err := g.kc.AuthorizationV1().SubjectAccessReviews().Create(ctx, &authorizationv1.SubjectAccessReview{
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User:   user.Username,
			Groups: user.Groups,
			UID:    user.UID,
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Namespace: namespace,
				Verb:      "get",
				Group:     "waf.kubewaf.io",
				Version:   "v1alpha1",
				Resource:  "wafpolicies",
			},
		},
	}, metav1.CreateOptions{})
	if err != nil || access == nil || !access.Status.Allowed {
		return "", fmt.Errorf("denied")
	}
	return user.Username, nil
}

func bearer(header string) string {
	const prefix = "Bearer "
	if len(header) < len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(header[len(prefix):])
}

type window struct {
	start time.Time
	n     int
}

// limiter allows a fixed number of calls per key in a minute.
type limiter struct {
	mu    sync.Mutex
	limit int
	seen  map[string]window
}

func (l *limiter) allow(key string, now time.Time) bool {
	if l.limit <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil {
		l.seen = map[string]window{}
	}
	for k, w := range l.seen {
		if now.Sub(w.start) >= time.Minute {
			delete(l.seen, k)
		}
	}
	if _, ok := l.seen[key]; !ok && len(l.seen) >= 256 {
		return false
	}
	w := l.seen[key]
	if w.start.IsZero() || now.Sub(w.start) >= time.Minute {
		l.seen[key] = window{start: now, n: 1}
		return true
	}
	if w.n >= l.limit {
		return false
	}
	w.n++
	l.seen[key] = w
	return true
}

// namespaceClient lists ordinary objects only in the caller's namespace.
// ReferenceGrants are read in the namespace the resolver asks for, and a Get
// may cross namespaces after that grant check. The operator identity is used
// for both. The caller's token is not impersonated.
type namespaceClient struct {
	client.Client
	namespace string
}

func (n namespaceClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if _, ok := list.(*gatewayv1.ReferenceGrantList); ok {
		return n.Client.List(ctx, list, opts...)
	}
	lo := &client.ListOptions{}
	for _, opt := range opts {
		opt.ApplyToList(lo)
	}
	if lo.Namespace != "" && lo.Namespace != n.namespace {
		return fmt.Errorf("denied")
	}
	opts = append(opts, client.InNamespace(n.namespace))
	return n.Client.List(ctx, list, opts...)
}
