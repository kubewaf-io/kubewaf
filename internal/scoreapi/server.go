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

// Package scoreapi serves POST /v1/score. It resolves a Protection the same
// way the controller does and returns score.Compute. It does not write
// status and does not call score.Set.
package scoreapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	"github.com/kubewaf-io/kubewaf/internal/compile"
	v1alpha1 "github.com/kubewaf-io/kubewaf/internal/controller/v1alpha1"
	"github.com/kubewaf-io/kubewaf/internal/resolve"
	"github.com/kubewaf-io/kubewaf/internal/score"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const path = "/v1/score"

// Server is a controller-runtime Runnable. It runs on every replica.
// When RequireAuth is set, Gate must accept the caller before the body is scored.
type Server struct {
	BindAddress string
	Client      client.Client
	RequireAuth bool
	Gate        Gate
	limit       limiter
}

// NeedLeaderElection keeps the endpoint up on replicas that are not the leader.
func (s *Server) NeedLeaderElection() bool { return false }

// Start serves until ctx is cancelled.
func (s *Server) Start(ctx context.Context) error {
	srv := &http.Server{Addr: s.BindAddress, Handler: s}
	errCh := make(chan error, 1)
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()
	select {
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
		return nil
	case err := <-errCh:
		return err
	}
}

// ServeHTTP implements POST /v1/score.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != path {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		write(w, http.StatusBadRequest, response{Findings: []wafv1alpha1.Finding{}, Error: "read body"})
		return
	}
	obj, err := decodeProtection(body)
	if err != nil {
		write(w, http.StatusBadRequest, response{Findings: []wafv1alpha1.Finding{}, Error: err.Error()})
		return
	}
	if obj.Namespace == "" {
		write(w, http.StatusOK, response{Findings: []wafv1alpha1.Finding{}, Error: "metadata.namespace is required"})
		return
	}
	reader := s.Client
	if s.RequireAuth {
		token := bearer(r.Header.Get("Authorization"))
		if s.limit.limit == 0 {
			s.limit.limit = 30
		}
		if token == "" || s.Gate == nil {
			write(w, http.StatusUnauthorized, response{Findings: []wafv1alpha1.Finding{}, Error: "denied"})
			return
		}
		if !s.limit.allow(token, time.Now()) {
			write(w, http.StatusTooManyRequests, response{Findings: []wafv1alpha1.Finding{}, Error: "denied"})
			return
		}
		c, err := s.Gate.Allow(r.Context(), token, obj.Namespace)
		if err != nil {
			write(w, http.StatusForbidden, response{Findings: []wafv1alpha1.Finding{}, Error: "denied"})
			return
		}
		reader = c
	}
	in, sets, ok, _, message := v1alpha1.ResolveProtection(r.Context(), reader, obj)
	if !ok {
		write(w, http.StatusOK, response{Findings: []wafv1alpha1.Finding{}, Error: message})
		return
	}
	got := score.Compute(score.Input{
		Spec:       in.Spec,
		Sets:       included(sets),
		Rules:      append(append([]seclangv1alpha1.SecRule{}, in.Rules...), in.RuleSetRules...),
		Actions:    append(append([]seclangv1alpha1.SecAction{}, in.Actions...), in.RuleSetActions...),
		Exclusions: in.Exclusions,
		CRS:        in.CRS,
		CRSWinner:  in.CRSWinner,
		Overridden: overridden(in.CRSOverridden),
	})
	findings := got.Findings
	if findings == nil {
		findings = []wafv1alpha1.Finding{}
	}
	value := got.Value
	write(w, http.StatusOK, response{Value: &value, Grade: got.Grade, Findings: findings})
}

type response struct {
	Value    *int32                `json:"value,omitempty"`
	Grade    string                `json:"grade,omitempty"`
	Findings []wafv1alpha1.Finding `json:"findings"`
	Error    string                `json:"error,omitempty"`
}

func write(w http.ResponseWriter, code int, body response) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func decodeProtection(body []byte) (*wafv1alpha1.Protection, error) {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, fmt.Errorf("body is not JSON")
	}
	if raw, ok := envelope["request.object"]; ok {
		return unmarshalProtection(raw)
	}
	if raw, ok := envelope["request"]; ok {
		var request map[string]json.RawMessage
		if err := json.Unmarshal(raw, &request); err != nil {
			return nil, fmt.Errorf("request is not an object")
		}
		obj, ok := request["object"]
		if !ok {
			return nil, fmt.Errorf("request.object is missing")
		}
		return unmarshalProtection(obj)
	}
	if raw, ok := envelope["object"]; ok {
		return unmarshalProtection(raw)
	}
	return unmarshalProtection(body)
}

func unmarshalProtection(raw []byte) (*wafv1alpha1.Protection, error) {
	var obj wafv1alpha1.Protection
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("body is not a Protection")
	}
	if obj.Kind != "" && obj.Kind != "Protection" {
		return nil, fmt.Errorf("kind %s is not Protection", obj.Kind)
	}
	return &obj, nil
}

func included(sets []resolve.SetInfo) []score.Included {
	out := make([]score.Included, len(sets))
	for i, item := range sets {
		out[i] = score.Included{Kind: item.Kind, Namespace: item.Namespace, Name: item.Name, Labels: item.Labels}
	}
	return out
}

func overridden(notes []compile.CRSNote) []score.OverriddenCRS {
	out := make([]score.OverriddenCRS, len(notes))
	for i, note := range notes {
		out[i] = score.OverriddenCRS{Namespace: note.Namespace, Name: note.Name, Paranoia: note.Paranoia}
	}
	return out
}
