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
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Gate checks a caller token and returns a client limited to that caller.
type Gate interface {
	Allow(ctx context.Context, token, namespace string) (client.Client, error)
}

// KubernetesGate reviews the token and impersonates the authenticated user.
type KubernetesGate struct {
	cfg    *rest.Config
	scheme *runtime.Scheme
	kc     kubernetes.Interface
}

// NewKubernetesGate uses the operator config for token and access reviews.
func NewKubernetesGate(cfg *rest.Config, scheme *runtime.Scheme) (*KubernetesGate, error) {
	kc, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &KubernetesGate{cfg: cfg, scheme: scheme, kc: kc}, nil
}

// Allow accepts a token whose user can get Protections in namespace.
func (g *KubernetesGate) Allow(ctx context.Context, token, namespace string) (client.Client, error) {
	review, err := g.kc.AuthenticationV1().TokenReviews().Create(ctx, &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{Token: token},
	}, metav1.CreateOptions{})
	if err != nil || review == nil || !review.Status.Authenticated || review.Status.User.Username == "" {
		return nil, fmt.Errorf("denied")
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
				Resource:  "protections",
			},
		},
	}, metav1.CreateOptions{})
	if err != nil || access == nil || !access.Status.Allowed {
		return nil, fmt.Errorf("denied")
	}
	cfg := rest.CopyConfig(g.cfg)
	cfg.Impersonate = rest.ImpersonationConfig{
		UserName: user.Username,
		UID:      user.UID,
		Groups:   user.Groups,
	}
	c, err := client.New(cfg, client.Options{Scheme: g.scheme})
	if err != nil {
		return nil, fmt.Errorf("denied")
	}
	return c, nil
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
