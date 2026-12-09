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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func TestEmptyWAFPolicyScores47(t *testing.T) {
	srv := newServer(t)
	for _, body := range []string{
		wafpolicyBody(t, nil),
		`{"object":` + wafpolicyBody(t, nil) + `}`,
		`{"request.object":` + wafpolicyBody(t, nil) + `}`,
		`{"kind":"AdmissionReview","request":{"object":` + wafpolicyBody(t, nil) + `}}`,
	} {
		got := post(t, srv, body)
		if got.Code != http.StatusOK {
			t.Fatalf("status %d %s", got.Code, got.Body.String())
		}
		var out response
		if err := json.Unmarshal(got.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if out.Error != "" || out.Value == nil || *out.Value != 47 || out.Grade != "D" {
			t.Fatalf("%s", got.Body.String())
		}
	}
	if scoreSeries() != 0 {
		t.Fatal("score endpoint recorded a gauge")
	}
}

func TestMissingRuleSetIs200(t *testing.T) {
	srv := newServer(t)
	refs := []wafv1alpha1.ObjectRef{{
		Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindRuleSet, Name: "missing",
	}}
	got := post(t, srv, wafpolicyBody(t, refs))
	if got.Code != http.StatusOK {
		t.Fatalf("status %d", got.Code)
	}
	var out response
	if err := json.Unmarshal(got.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Value != nil || out.Error == "" {
		t.Fatalf("%s", got.Body.String())
	}
}

func TestBaselineRuleSetScores100(t *testing.T) {
	req, resp := true, true
	obj := &wafv1alpha1.WAFPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "app"},
		Spec: wafv1alpha1.WAFPolicySpec{
			Mode: "Blocking", Inspection: "Full",
			RequestBodyAccess: &req, ResponseBodyAccess: &resp,
			RuleSetRefs: []wafv1alpha1.ObjectRef{{Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindRuleSet, Name: "baseline"}},
		},
	}
	set := &wafv1alpha1.RuleSet{
		ObjectMeta: metav1.ObjectMeta{Name: "baseline", Namespace: "app"},
		Spec: wafv1alpha1.RuleSetSpec{RuleRefs: []wafv1alpha1.ObjectRef{{
			Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindCRS, Name: "pl4",
		}}},
	}
	crs := &wafv1alpha1.CRS{
		ObjectMeta: metav1.ObjectMeta{Name: "pl4", Namespace: "app"},
		Spec:       wafv1alpha1.CRSSpec{Paranoia: 4},
	}
	srv := &Server{Client: testClient(t, set, crs)}
	raw, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	got := post(t, srv, string(raw))
	var out response
	if err := json.Unmarshal(got.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if got.Code != http.StatusOK || out.Error != "" || out.Value == nil || *out.Value != 100 || out.Grade != "A" {
		t.Fatalf("%d %s", got.Code, got.Body.String())
	}
}

func TestCrossNamespaceRuleSetUsesTheGrant(t *testing.T) {
	set := &wafv1alpha1.RuleSet{
		ObjectMeta: metav1.ObjectMeta{Name: "baseline", Namespace: "security"},
	}
	name := gatewayv1.ObjectName("baseline")
	grant := &gatewayv1.ReferenceGrant{
		ObjectMeta: metav1.ObjectMeta{Name: "allow", Namespace: "security"},
		Spec: gatewayv1.ReferenceGrantSpec{
			From: []gatewayv1.ReferenceGrantFrom{{
				Group: "waf.kubewaf.io", Kind: "WAFPolicy", Namespace: "app",
			}},
			To: []gatewayv1.ReferenceGrantTo{{
				Group: "waf.kubewaf.io", Kind: "RuleSet", Name: &name,
			}},
		},
	}
	refs := []wafv1alpha1.ObjectRef{{
		Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindRuleSet, Name: "baseline", Namespace: "security",
	}}
	body := wafpolicyBody(t, refs)
	srv := &Server{Client: testClient(t, set, grant), RequireAuth: true, Gate: stubGate{user: "alice"}}
	req := httptest.NewRequest(http.MethodPost, "/v1/score", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer caller")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	var out response
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK || out.Error != "" || out.Value == nil {
		t.Fatalf("with grant: %d %s", rec.Code, rec.Body.String())
	}
	denied := &Server{Client: testClient(t, set), RequireAuth: true, Gate: stubGate{user: "alice"}}
	req = httptest.NewRequest(http.MethodPost, "/v1/score", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer caller")
	rec = httptest.NewRecorder()
	denied.ServeHTTP(rec, req)
	out = response{}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK || out.Error == "" || out.Value != nil {
		t.Fatalf("without grant: %d %s", rec.Code, rec.Body.String())
	}
}

func TestNamespaceRequired(t *testing.T) {
	body := `{"apiVersion":"waf.kubewaf.io/v1alpha1","kind":"WAFPolicy","metadata":{"name":"edge"},"spec":{}}`
	got := post(t, newServer(t), body)
	var out response
	if err := json.Unmarshal(got.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if got.Code != http.StatusOK || out.Error == "" || out.Value != nil {
		t.Fatalf("%d %s", got.Code, got.Body.String())
	}
}

func TestBadJSON(t *testing.T) {
	got := post(t, newServer(t), "{")
	if got.Code != http.StatusBadRequest {
		t.Fatalf("status %d", got.Code)
	}
}

func TestMethod(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/v1/score", nil)
	rec := httptest.NewRecorder()
	newServer(t).ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status %d", rec.Code)
	}
}

func newServer(t *testing.T) *Server {
	t.Helper()
	return &Server{Client: testClient(t)}
}

func testClient(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := seclangv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := wafv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := gatewayv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
}

func wafpolicyBody(t *testing.T, refs []wafv1alpha1.ObjectRef) string {
	t.Helper()
	obj := &wafv1alpha1.WAFPolicy{
		TypeMeta:   metav1.TypeMeta{APIVersion: "waf.kubewaf.io/v1alpha1", Kind: "WAFPolicy"},
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "app"},
		Spec:       wafv1alpha1.WAFPolicySpec{RuleSetRefs: refs},
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func post(t *testing.T, srv *Server, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/score", strings.NewReader(body))
	req = req.WithContext(context.Background())
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

type stubGate struct {
	user string
	err  error
}

func (g stubGate) Allow(context.Context, string, string) (string, error) {
	if g.err != nil {
		return "", g.err
	}
	if g.user == "" {
		return "caller", nil
	}
	return g.user, nil
}

func TestScoreRequiresACaller(t *testing.T) {
	open := newServer(t)
	srv := &Server{Client: open.Client, RequireAuth: true, Gate: stubGate{}}
	body := wafpolicyBody(t, nil)
	denied := post(t, srv, body)
	if denied.Code != http.StatusUnauthorized || !strings.Contains(denied.Body.String(), "denied") {
		t.Fatalf("missing token: %d %s", denied.Code, denied.Body.String())
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/score", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer caller")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("accepted caller: %d %s", rec.Code, rec.Body.String())
	}
	srv.Gate = stubGate{err: context.Canceled}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/score", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer caller")
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "denied") {
		t.Fatalf("rejected caller: %d %s", rec.Code, rec.Body.String())
	}
}

func scoreSeries() int {
	families, err := ctrlmetrics.Registry.Gather()
	if err != nil {
		return -1
	}
	for _, family := range families {
		if family.GetName() == "kubewaf_wafpolicy_score" {
			return len(family.GetMetric())
		}
	}
	return 0
}
