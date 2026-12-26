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

package compile

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestRequestBodyAccessExceptionExactPathAndMethod(t *testing.T) {
	on := true
	bundle, err := BuildWAFPolicy(WAFPolicyInput{
		Namespace: "buttah-cloud-prod",
		Name:      "immich",
		Spec: wafv1alpha1.WAFPolicySpec{
			Mode:              "Blocking",
			Inspection:        "Full",
			RequestBodyAccess: &on,
			RequestBodyAccessExceptions: []wafv1alpha1.RequestBodyAccessException{{
				Reason: "Immich Android uploads exceed the Envoy buffer",
				Match: wafv1alpha1.ExclusionMatch{
					Paths:   []wafv1alpha1.ExclusionPath{{Exact: "/api/assets"}},
					Methods: []string{"POST"},
				},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "SecRule REQUEST_FILENAME \"@rx ^/api/assets$\" \"id:988000,phase:1,pass,nolog,chain\"\nSecRule REQUEST_METHOD \"@rx ^(?:POST)$\" \"t:none,ctl:requestBodyAccess=off\""
	if !strings.Contains(bundle.After, want) {
		t.Fatalf("missing exception rule\n%s", bundle.After)
	}
	owasp := strings.Index(bundle.After, "Include @owasp_crs/*.conf")
	rule := strings.Index(bundle.After, "id:988000")
	if owasp < 0 || rule < 0 || rule > owasp {
		t.Fatalf("exception must precede CRS\n%s", bundle.After)
	}
	if err := ParseWAFPolicy(bundle); err != nil {
		t.Fatal(err)
	}
}

func TestRequestBodyAccessExceptionShapes(t *testing.T) {
	on := true
	bundle, err := BuildWAFPolicy(WAFPolicyInput{
		Namespace: "ns", Name: "edge",
		Spec: wafv1alpha1.WAFPolicySpec{
			RequestBodyAccess: &on,
			RequestBodyAccessExceptions: []wafv1alpha1.RequestBodyAccessException{
				{Reason: "prefix", Match: wafv1alpha1.ExclusionMatch{Paths: []wafv1alpha1.ExclusionPath{{Prefix: "/upload"}}}},
				{Reason: "regex", Match: wafv1alpha1.ExclusionMatch{Paths: []wafv1alpha1.ExclusionPath{{Regex: `^/files/[0-9]+$`}}}},
				{Reason: "methods", Match: wafv1alpha1.ExclusionMatch{Methods: []string{"PUT", "POST"}}},
				{Reason: "two paths", Match: wafv1alpha1.ExclusionMatch{Paths: []wafv1alpha1.ExclusionPath{{Exact: "/a"}, {Exact: "/b"}}}},
			},
		},
		Exclusions: []wafv1alpha1.Exclusion{
			exclusion("ns", "headers-path", &wafv1alpha1.ExclusionMatch{Paths: []wafv1alpha1.ExclusionPath{{Exact: "/api"}}}, []int32{920274}, nil, []string{"REQUEST_HEADERS:x"}),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	after := bundle.After
	for _, id := range []string{"id:988000", "id:988001", "id:988002", "id:988003"} {
		if !strings.Contains(after, id) {
			t.Fatalf("missing %s\n%s", id, after)
		}
	}
	if !strings.Contains(after, `@rx ^/upload(?:/|$)`) {
		t.Fatalf("prefix\n%s", after)
	}
	if !strings.Contains(after, `@rx ^/files/[0-9]+$`) {
		t.Fatalf("regex\n%s", after)
	}
	if !strings.Contains(after, `SecRule REQUEST_METHOD "@rx ^(?:PUT|POST)$" "id:988002,phase:1,pass,nolog,ctl:requestBodyAccess=off"`) {
		t.Fatalf("methods\n%s", after)
	}
	if !strings.Contains(after, `@rx (?:^/a$|^/b$)`) {
		t.Fatalf("two paths\n%s", after)
	}
	body := strings.Index(after, "id:988000")
	excl := strings.Index(after, "ruleRemoveTargetById=920274")
	owasp := strings.Index(after, "Include @owasp_crs/*.conf")
	if body < 0 || excl < body || owasp < excl {
		t.Fatalf("order body, exclusion, CRS\n%s", after)
	}
	if strings.Count(after, "ctl:requestBodyAccess=off") != 4 {
		t.Fatalf("ctl count\n%s", after)
	}
}

func TestRequestBodyAccessFalseSkipsExceptions(t *testing.T) {
	off := false
	bundle, err := BuildWAFPolicy(WAFPolicyInput{
		Namespace: "ns", Name: "edge",
		Spec: wafv1alpha1.WAFPolicySpec{
			RequestBodyAccess: &off,
			RequestBodyAccessExceptions: []wafv1alpha1.RequestBodyAccessException{{
				Reason: "uploads",
				Match:  wafv1alpha1.ExclusionMatch{Paths: []wafv1alpha1.ExclusionPath{{Exact: "/api/assets"}}},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(bundle.After, "ctl:requestBodyAccess=off") || strings.Contains(bundle.After, "id:988000") {
		t.Fatalf("no-op exceptions were emitted\n%s", bundle.After)
	}
	if bundle.RequestBodyAccess {
		t.Fatal("request body access stayed on")
	}
}

func TestRequestBodyAccessExceptionValidation(t *testing.T) {
	cases := []wafv1alpha1.WAFPolicySpec{
		{RequestBodyAccessExceptions: []wafv1alpha1.RequestBodyAccessException{{
			Reason: "empty match",
		}}},
		{RequestBodyAccessExceptions: []wafv1alpha1.RequestBodyAccessException{{
			Match: wafv1alpha1.ExclusionMatch{Methods: []string{"POST"}},
		}}},
		{RequestBodyAccessExceptions: []wafv1alpha1.RequestBodyAccessException{{
			Reason: "two kinds",
			Match:  wafv1alpha1.ExclusionMatch{Paths: []wafv1alpha1.ExclusionPath{{Exact: "/a", Prefix: "/a"}}},
		}}},
		{RequestBodyAccessExceptions: []wafv1alpha1.RequestBodyAccessException{{
			Reason: "bad regex",
			Match:  wafv1alpha1.ExclusionMatch{Paths: []wafv1alpha1.ExclusionPath{{Regex: "("}}},
		}}},
	}
	for _, spec := range cases {
		if err := ValidateWAFPolicySpec(&spec); err == nil {
			t.Fatalf("accepted %+v", spec.RequestBodyAccessExceptions)
		}
		if _, err := BuildWAFPolicy(WAFPolicyInput{Namespace: "ns", Name: "edge", Spec: spec}); err == nil {
			t.Fatalf("compiled %+v", spec.RequestBodyAccessExceptions)
		}
	}
	ok := wafv1alpha1.WAFPolicySpec{RequestBodyAccessExceptions: []wafv1alpha1.RequestBodyAccessException{{
		Reason: "uploads",
		Match:  wafv1alpha1.ExclusionMatch{Paths: []wafv1alpha1.ExclusionPath{{Exact: "/api/assets"}}, Methods: []string{"POST"}},
	}}}
	if err := ValidateWAFPolicySpec(&ok); err != nil {
		t.Fatal(err)
	}
}

func TestUserRequestBodyAccessOffStillRejected(t *testing.T) {
	rule := seclangv1alpha1.SecRule{ObjectMeta: metav1.ObjectMeta{Name: "skip-body"}, Spec: seclangv1alpha1.SecRuleSpec{
		Metadata: seclangv1alpha1.Metadata{ID: 100010, Phase: 1},
		Chain: []seclangv1alpha1.ChainLink{{
			Targets:  []seclangv1alpha1.Target{{Name: seclangv1alpha1.REQUEST_FILENAME}},
			Operator: seclangv1alpha1.Operator{Name: seclangv1alpha1.Streq, Value: "/api/assets"},
			Actions: &seclangv1alpha1.Actions{
				Disruptive:    &seclangv1alpha1.DisruptiveAction{Type: seclangv1alpha1.Pass},
				NonDisruptive: []seclangv1alpha1.NonDisruptiveAction{{Type: seclangv1alpha1.Ctl, Value: "requestBodyAccess=Off"}},
			},
		}},
	}}
	if _, err := EmitRule(&rule); err == nil {
		t.Fatal("user ctl:requestBodyAccess=Off was accepted")
	}
	limit := rule.DeepCopy()
	limit.Spec.Chain[0].Actions.NonDisruptive[0].Value = "requestBodyLimit=1048576"
	if _, err := EmitRule(limit); err == nil {
		t.Fatal("user ctl:requestBodyLimit was accepted")
	}
	on := true
	if _, err := BuildWAFPolicy(WAFPolicyInput{
		Namespace: "ns", Name: "edge",
		Spec: wafv1alpha1.WAFPolicySpec{
			RequestBodyAccess: &on,
			RequestBodyAccessExceptions: []wafv1alpha1.RequestBodyAccessException{{
				Reason: "uploads",
				Match:  wafv1alpha1.ExclusionMatch{Paths: []wafv1alpha1.ExclusionPath{{Exact: "/api/assets"}}},
			}},
		},
		Rules: []seclangv1alpha1.SecRule{rule},
	}); err == nil {
		t.Fatal("bundle accepted a user requestBodyAccess=Off rule")
	}
}

func TestRequestBodyAccessOffOnMatchingRequest(t *testing.T) {
	on := true
	bundle, err := BuildWAFPolicy(WAFPolicyInput{
		Namespace: "ns", Name: "edge",
		Spec: wafv1alpha1.WAFPolicySpec{
			Inspection:        "Full",
			RequestBodyAccess: &on,
			RequestBodyAccessExceptions: []wafv1alpha1.RequestBodyAccessException{{
				Reason: "uploads",
				Match: wafv1alpha1.ExclusionMatch{
					Paths:   []wafv1alpha1.ExclusionPath{{Exact: "/api/assets"}},
					Methods: []string{"POST"},
				},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(bundle.After, "SecRule REQUEST_FILENAME")
	end := strings.Index(bundle.After, "Include @owasp_crs/*.conf")
	if start < 0 || end < start {
		t.Fatalf("exception rule missing\n%s", bundle.After)
	}
	rule := `SecRule ARGS:q "@contains attack" "id:100020,phase:2,deny,status:403,log,msg:'body'"`
	directives := "SecRuleEngine On\nSecRequestBodyAccess On\n" + bundle.After[start:end] + rule + "\n"
	if bodyBlocked(t, directives, "POST", "/api/assets", "q=attack") {
		t.Fatal("matching upload still inspected the request body")
	}
	if !bodyBlocked(t, directives, "POST", "/api/other", "q=attack") {
		t.Fatal("non-matching path skipped body inspection")
	}
	if !bodyBlocked(t, directives, "PUT", "/api/assets", "q=attack") {
		t.Fatal("non-matching method skipped body inspection")
	}
}

func bodyBlocked(t *testing.T, directives, method, uriPath, body string) bool {
	t.Helper()
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer func() { _ = tx.Close() }()
	tx.ProcessURI("https://photos.example"+uriPath, method, "HTTP/1.1")
	tx.AddRequestHeader("Host", "photos.example")
	tx.AddRequestHeader("Content-Type", "application/x-www-form-urlencoded")
	if it := tx.ProcessRequestHeaders(); it != nil {
		return true
	}
	if it, _, err := tx.WriteRequestBody([]byte(body)); err != nil {
		t.Fatal(err)
	} else if it != nil {
		return true
	}
	it, err := tx.ProcessRequestBody()
	if err != nil {
		t.Fatal(err)
	}
	return it != nil || tx.IsInterrupted()
}
