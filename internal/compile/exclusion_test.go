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
	"fmt"
	"strings"
	"testing"
	"time"

	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"

	"github.com/corazawaf/coraza/v3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestPathScopedPhase1Exclusion(t *testing.T) {
	obj := &wafv1alpha1.Exclusion{
		ObjectMeta: metav1.ObjectMeta{Namespace: "buttah-cloud-prod", Name: "headers-path"},
		Spec: wafv1alpha1.ExclusionSpec{
			Reason: "HTTP/2 :path is not a request header",
			Rules:  wafv1alpha1.ExclusionRules{IDs: []int32{920274}},
			Match: &wafv1alpha1.ExclusionMatch{Paths: []wafv1alpha1.ExclusionPath{{
				Prefix: "/api/socket.io/",
			}}},
			Targets: []string{"REQUEST_HEADERS::path"},
		},
	}
	compiled, expired, err := CompileExclusion(obj, time.Now())
	if err != nil || expired || len(compiled.Early) != 1 {
		t.Fatal(err, expired, compiled)
	}
	// The generated rule is placed before the phase-1 CRS rule, which is how
	// the bundle inserts it before Include @owasp_crs.
	directives := "SecRuleEngine On\n" + compiled.Early[0] + "\n" +
		`SecRule REQUEST_HEADERS "@rx \?" "id:920274,phase:1,deny,status:403,log,msg:'invalid char'"` + "\n"
	if requestBlocked(t, directives, "/api/socket.io/", "/api/socket.io/?EIO=4&transport=websocket") {
		t.Fatal("path-scoped exclusion did not skip phase-1 rule 920274")
	}
	plain := "SecRuleEngine On\n" +
		`SecRule REQUEST_HEADERS "@rx \?" "id:920274,phase:1,deny,status:403,log,msg:'invalid char'"` + "\n"
	if !headerBlocked(t, plain, ":path", "/api/socket.io/?EIO=4&transport=websocket") {
		t.Fatal("920274 stand-in did not match :path")
	}
	other := "SecRuleEngine On\n" + compiled.Early[0] + "\n" +
		`SecRule REQUEST_HEADERS "@rx \?" "id:920274,phase:1,deny,status:403,log,msg:'invalid char'"` + "\n"
	if !requestBlocked(t, other, "/album", "/album?x=1") {
		t.Fatal("exclusion also dropped 920274 off the matched path")
	}
	if _, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives)); err != nil {
		t.Fatal(err)
	}
}

func TestPrefixStopsAtAPathSegment(t *testing.T) {
	obj := &wafv1alpha1.Exclusion{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "api"},
		Spec: wafv1alpha1.ExclusionSpec{
			Reason:  "only /api",
			Rules:   wafv1alpha1.ExclusionRules{IDs: []int32{920274}},
			Match:   &wafv1alpha1.ExclusionMatch{Paths: []wafv1alpha1.ExclusionPath{{Prefix: "/api"}}},
			Targets: []string{"REQUEST_HEADERS::path"},
		},
	}
	compiled, expired, err := CompileExclusion(obj, time.Now())
	if err != nil || expired || len(compiled.Early) != 1 {
		t.Fatal(err, expired, compiled)
	}
	if !strings.Contains(compiled.Early[0], `(?:/|$)`) {
		t.Fatalf("prefix was not anchored: %s", compiled.Early[0])
	}
	rule := `SecRule REQUEST_HEADERS "@rx \?" "id:920274,phase:1,deny,status:403,log,msg:'invalid char'"`
	directives := "SecRuleEngine On\n" + compiled.Early[0] + "\n" + rule + "\n"
	if !requestBlocked(t, directives, "/apiv2", "/apiv2?x=1") {
		t.Fatal("/apiv2 was excluded")
	}
	if requestBlocked(t, directives, "/api", "/api?x=1") {
		t.Fatal("/api was not excluded")
	}
	if requestBlocked(t, directives, "/api/v2", "/api/v2?x=1") {
		t.Fatal("/api/v2 was not excluded")
	}
	root := obj.DeepCopy()
	root.Spec.Match.Paths[0].Prefix = "/"
	rootCompiled, _, err := CompileExclusion(root, time.Now())
	if err != nil || !strings.Contains(rootCompiled.Early[0], `"@rx ^/"`) {
		t.Fatalf("prefix / should match every path: %v %s", err, rootCompiled.Early)
	}
}

func TestGeneratedExclusionIDCollision(t *testing.T) {
	base := ExclusionRuleID("ns", "a")
	other := ""
	for i := 0; i < 200000; i++ {
		name := fmt.Sprintf("n%d", i)
		if ExclusionRuleID("ns", name) == base {
			other = name
			break
		}
	}
	if other == "" {
		t.Fatal("no generated id collision in the search")
	}
	match := &wafv1alpha1.ExclusionMatch{Paths: []wafv1alpha1.ExclusionPath{{Exact: "/a"}}}
	_, err := DedupeExclusions([]wafv1alpha1.Exclusion{
		exclusion("ns", "a", match, []int32{942100}, nil, nil),
		exclusion("ns", other, match, []int32{942110}, nil, nil),
	})
	if err == nil || !strings.Contains(err.Error(), "id ") {
		t.Fatal(err)
	}
}

func TestWebDAVMethodMatch(t *testing.T) {
	obj := &wafv1alpha1.Exclusion{
		ObjectMeta: metav1.ObjectMeta{Namespace: "mail", Name: "sogo-dav"},
		Spec: wafv1alpha1.ExclusionSpec{
			Reason:  "CardDAV REPORT XML is not an attack",
			Rules:   wafv1alpha1.ExclusionRules{IDs: []int32{942432}},
			Match:   &wafv1alpha1.ExclusionMatch{Paths: []wafv1alpha1.ExclusionPath{{Prefix: "/SOGo/dav"}}, Methods: []string{"REPORT", "PROPFIND", "MKCALENDAR"}},
			Targets: []string{"REQUEST_XML:/*"},
		},
	}
	compiled, expired, err := CompileExclusion(obj, time.Now())
	if err != nil || expired || len(compiled.Early) != 1 {
		t.Fatal(err, expired, compiled)
	}
	rule := compiled.Early[0]
	if !strings.Contains(rule, `"@rx ^/SOGo/dav(?:/|$)"`) || !strings.Contains(rule, `"@rx ^(?:REPORT|PROPFIND|MKCALENDAR)$"`) {
		t.Fatalf("WebDAV method match was not emitted: %s", rule)
	}
}

func TestExclusionValidation(t *testing.T) {
	bare := exclusion("ns", "bare", nil, nil, []string{"attack-sqli"}, []string{"ARGS"})
	if err := ValidateExclusion(&bare); err == nil || !strings.Contains(err.Error(), "collection:key") {
		t.Fatal(err)
	}
	core := exclusion("ns", "core", nil, []int32{949110}, nil, nil)
	if err := ValidateExclusion(&core); err == nil || !strings.Contains(err.Error(), "cannot be excluded") {
		t.Fatal(err)
	}
	bad := exclusion("ns", "re", &wafv1alpha1.ExclusionMatch{Paths: []wafv1alpha1.ExclusionPath{{Regex: "("}}}, nil, []string{"attack-xss"}, nil)
	if err := ValidateExclusion(&bad); err == nil {
		t.Fatal("broken regex accepted")
	}
	past := exclusion("ns", "old", nil, []int32{920273}, nil, nil)
	past.Spec.ExpiresAt = &metav1.Time{Time: time.Now().Add(-time.Hour)}
	_, expired, err := CompileExclusion(&past, time.Now())
	if err != nil || !expired {
		t.Fatal(err, expired)
	}
}

func requestBlocked(t *testing.T, directives, uriPath, value string) bool {
	t.Helper()
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer func() { _ = tx.Close() }()
	tx.ProcessURI("https://photos.buttah.cloud"+uriPath, "GET", "HTTP/2.0")
	tx.AddRequestHeader("Host", "photos.buttah.cloud")
	tx.AddRequestHeader(":path", value)
	if it := tx.ProcessRequestHeaders(); it != nil {
		return true
	}
	return tx.IsInterrupted()
}
