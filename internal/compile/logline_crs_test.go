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
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"

	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"

	crs4 "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/kubewaf-io/kubewaf/internal/blocklog"
)

// sqlCookie is a cookie value CRS 4.25 rule 942340 matches. The Envoy session
// cookie documented in troubleshooting-blocks.md does not match 942340 on
// this CRS release; that write-up used a stand-in operator.
const sqlCookie = "in(select 1)"

func TestSummaryLineAgainstCRS(t *testing.T) {
	cases := []struct {
		name     string
		paranoia int
		path     string
		header   string
		value    string
		cookie   string
		values   bool
		wantID   string
		wantVar  string
		wantVal  string
		plField  func(*blocklog.AnomalyScores) string
	}{
		{
			name: "cookie-942340", paranoia: 2, path: "/immich", cookie: sqlCookie,
			wantID: "942340", wantVar: "REQUEST_COOKIES:Session-A",
			plField: func(s *blocklog.AnomalyScores) string { return s.PL2 },
		},
		{
			name: "path-941120", paranoia: 1, path: thumbnailPath, header: ":path", value: thumbnailPath,
			wantID: "941120", wantVar: "REQUEST_HEADERS::path",
			plField: func(s *blocklog.AnomalyScores) string { return s.PL1 },
		},
		{
			name: "path-920274", paranoia: 4, path: thumbnailPath, header: ":path", value: thumbnailPath,
			wantID: "920274", wantVar: "REQUEST_HEADERS::path",
			plField: func(s *blocklog.AnomalyScores) string { return s.PL4 },
		},
		{
			name: "range-921230", paranoia: 4, path: "/video.mp4", header: "Range", value: "bytes=0-1024",
			wantID: "921230", wantVar: "REQUEST_HEADERS:range",
			plField: func(s *blocklog.AnomalyScores) string { return s.PL3 },
		},
		{
			name: "cookie-values", paranoia: 2, path: "/immich", cookie: sqlCookie, values: true,
			wantID: "942340", wantVar: "REQUEST_COOKIES:Session-A", wantVal: sqlCookie,
			plField: func(s *blocklog.AnomalyScores) string { return s.PL2 },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sum := runSummary(t, tc.paranoia, tc.values, tc.path, tc.header, tc.value, tc.cookie)
			if sum.Schema != blocklog.SchemaV2 || sum.Event != "kubewaf.block" || sum.Action != "deny" {
				t.Fatalf("identity %+v", sum)
			}
			host, _ := url.QueryUnescape(sum.Host)
			reqID, _ := url.QueryUnescape(sum.RequestID)
			if sum.Policy != "buttah-cloud-prod/immich" || host != "photos.buttah.cloud" || reqID != "req-"+tc.name {
				t.Fatalf("request fields %+v", sum)
			}
			if strings.Contains(sum.Host, `"`) || strings.Contains(sum.Path, `"`) {
				t.Fatalf("client field broke out of the JSON: %+v", sum)
			}
			if sum.Score == "" || sum.Score == "0" || sum.Threshold != "5" || sum.MatchesTruncated == "1" {
				t.Fatalf("score=%s threshold=%s truncated=%s", sum.Score, sum.Threshold, sum.MatchesTruncated)
			}
			if sum.Scores == nil || tc.plField(sum.Scores) == "" || tc.plField(sum.Scores) == "0" {
				t.Fatalf("scores %+v", sum.Scores)
			}
			var hit *blocklog.RuleHit
			for i := range sum.Rules {
				if sum.Rules[i].ID == tc.wantID && sum.Rules[i].Variable == tc.wantVar {
					hit = &sum.Rules[i]
					break
				}
			}
			if hit == nil {
				t.Fatalf("missing %s %s in %+v", tc.wantID, tc.wantVar, sum.Rules)
			}
			if tc.wantVal != "" && hit.Value != tc.wantVal {
				t.Fatalf("value %q", hit.Value)
			}
			if tc.wantVal == "" && hit.Value != "" {
				t.Fatalf("value logged without opt-in: %q", hit.Value)
			}
		})
	}
}

func TestRemoveByIDLoadsWithMatchSetvar(t *testing.T) {
	lines, err := blockSummaryRules(Input{SummaryKind: "WAFPolicy"}, "On")
	if err != nil {
		t.Fatal(err)
	}
	// Build writes Exclusion SecRuleRemoveById lines, including ranges, and
	// then the logging setvar on the detection-id ranges.
	body := strings.Join([]string{
		"SecRuleEngine On",
		matchStateInit(),
		"Include @crs-setup.conf.example",
		"Include @owasp_crs/*.conf",
		"SecRuleRemoveById 942100",
		"SecRuleRemoveById 920100-920200",
	}, "\n") + "\n" + strings.Join(lines, "\n") + "\n"
	if _, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(crs4.FS).WithDirectives(body)); err != nil {
		t.Fatal(err)
	}
}

func TestBenignRequestDoesNotLogSummary(t *testing.T) {
	_, sum := evalSummary(t, 1, false, "/healthz", "", "", "")
	if sum.Event != "" {
		t.Fatalf("benign request logged %+v", sum)
	}
}

func TestLongMatchesStayInsideTheLogLimit(t *testing.T) {
	payload := strings.Repeat("abc~", 250) // 1000 bytes, several chunks
	lines, err := summaryParts("kubewaf.block", "deny", "app/edge", "WAFPolicy", "app/Gateway/eg")
	if err != nil {
		t.Fatal(err)
	}
	var logged []string
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithErrorCallback(func(mr types.MatchedRule) {
			msg := mr.Message()
			if msg == "" {
				return
			}
			if len(msg) > corazaMsgLimit {
				t.Errorf("rule %d msg is %d bytes", mr.Rule().ID(), len(msg))
			}
			if !json.Valid([]byte(msg)) {
				t.Errorf("rule %d msg is not JSON: %s", mr.Rule().ID(), msg)
			}
			logged = append(logged, msg)
		}).
		WithDirectives("SecRuleEngine On\nSecAction \"id:1,phase:1,pass,nolog,setvar:tx.kubewaf_score=5,setvar:tx.kw_enc=" + payload + "\"\n" + strings.Join(lines, "\n") + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer func() { _ = tx.Close() }()
	tx.ProcessConnection("203.0.113.10", 1, "10.0.0.1", 80)
	tx.ProcessURI("http://example.test/", "GET", "HTTP/1.1")
	tx.AddRequestHeader("Host", "example.test")
	tx.ProcessRequestHeaders()
	tx.ProcessLogging()
	sum, err := blocklog.Join(logged)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Matches != payload {
		t.Fatalf("matches %d bytes, want %d", len(sum.Matches), len(payload))
	}
	if !json.Valid([]byte(logged[0])) {
		t.Fatal(logged[0])
	}
}

func runSummary(t *testing.T, paranoia int, values bool, path, header, value, cookie string) blocklog.Summary {
	t.Helper()
	interrupted, sum := evalSummary(t, paranoia, values, path, header, value, cookie)
	if !interrupted {
		t.Fatal("expected the anomaly score to deny")
	}
	if sum.Event == "" {
		t.Fatal("summary rule did not log")
	}
	return sum
}

func evalSummary(t *testing.T, paranoia int, values bool, path, header, value, cookie string) (bool, blocklog.Summary) {
	t.Helper()
	var logged []string
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithRootFS(crs4.FS).
		WithErrorCallback(func(mr types.MatchedRule) {
			msg := mr.Message()
			if msg == "" || !strings.HasPrefix(msg, "{") {
				return
			}
			if len(msg) > corazaMsgLimit {
				t.Errorf("rule %d msg is %d bytes", mr.Rule().ID(), len(msg))
			}
			logged = append(logged, msg)
		}).
		WithDirectives(summaryDirectives(t, paranoia, values)))
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer func() { _ = tx.Close() }()
	tx.ProcessConnection("203.0.113.10", 443, "10.0.0.1", 80)
	tx.ProcessURI("https://photos.buttah.cloud"+path, "GET", "HTTP/2.0")
	tx.AddRequestHeader("Host", "photos.buttah.cloud")
	tx.AddRequestHeader("X-Request-Id", "req-"+t.Name()[strings.LastIndex(t.Name(), "/")+1:])
	tx.AddRequestHeader(":authority", "photos.buttah.cloud")
	tx.AddRequestHeader(":method", "GET")
	tx.AddRequestHeader(":scheme", "https")
	if header != "" {
		tx.AddRequestHeader(header, value)
	}
	if cookie != "" {
		tx.AddRequestHeader("Cookie", "Session-A="+cookie)
	}
	tx.ProcessRequestHeaders()
	if _, err := tx.ProcessRequestBody(); err != nil {
		t.Fatal(err)
	}
	tx.ProcessLogging()
	sum, err := blocklog.Join(logged)
	if err != nil {
		t.Fatal(err)
	}
	return tx.IsInterrupted(), sum
}

func summaryDirectives(t *testing.T, paranoia int, values bool) string {
	t.Helper()
	in := Input{SummaryKind: "WAFPolicy"}
	in.Policy.Namespace = "buttah-cloud-prod"
	in.Policy.Name = "immich"
	if values {
		in.Policy.Logging = &wafv1alpha1.LoggingSpec{MatchedValues: true}
	}
	lines, err := blockSummaryRules(in, "On")
	if err != nil {
		t.Fatal(err)
	}
	// Paranoia is set after crs-setup and before the CRS rules, which is the
	// slot BuildWAFPolicy uses. The pseudo-header exclusion is left off so
	// :path still reaches 941120 and 920274.
	head := make([]string, 0, 6+len(lines))
	head = append(head,
		"SecRuleEngine On",
		"SecRequestBodyAccess On",
		matchStateInit(),
		"Include @crs-setup.conf.example",
		fmt.Sprintf(`SecAction "id:900991,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=%d,setvar:tx.detection_paranoia_level=%d"`, paranoia, paranoia),
		"Include @owasp_crs/*.conf",
	)
	return strings.Join(append(head, lines...), "\n") + "\n"
}

func TestBlockSummaryEncodesClientFields(t *testing.T) {
	lines, err := blockSummaryRules(Input{SummaryKind: "WAFPolicy"}, "On")
	if err != nil {
		t.Fatal(err)
	}
	last := lines[len(lines)-1]
	if strings.Contains(last, "REQUEST_HEADERS.Host") || strings.Contains(last, "%{REQUEST_FILENAME}") || strings.Contains(last, "%{REQUEST_METHOD}") {
		t.Fatalf("client field is copied into the line:\n%s", last)
	}
	text := strings.Join(lines, "\n")
	if !strings.Contains(text, "REQUEST_HEADERS.Host") || !strings.Contains(text, "t:urlEncode") || !strings.Contains(text, "tx.kw_host") {
		t.Fatalf("encoded fields missing:\n%s", text)
	}
}
