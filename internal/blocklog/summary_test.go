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

package blocklog

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/debuglog"
)

// sessionA is shaped like an Envoy Gateway session-persistence cookie: base64
// of a small protobuf, not SQL. Rule 942340 in CRS PL2 still matches it.
const sessionA = "ChBzb21lLXVwc3RyZWFtLXZhbHVlEg4xMDAuNjQuMC4xNzA6MjI4Mw=="

func TestSessionACookieSummary(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithDebugLogger(debuglog.Noop()).
		WithDirectives(sessionARules))
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer func() { _ = tx.Close() }()
	tx.ProcessConnection("203.0.113.10", 443, "10.0.0.1", 80)
	tx.ProcessURI("/immich", "GET", "HTTP/2.0")
	tx.AddRequestHeader("Host", "photos.buttah.cloud")
	tx.AddRequestHeader("X-Request-Id", "req-session-a")
	tx.AddRequestHeader("Cookie", "Session-A="+sessionA)
	tx.ProcessRequestHeaders()
	if _, err := tx.ProcessRequestBody(); err != nil {
		t.Fatal(err)
	}
	if !tx.IsInterrupted() {
		t.Fatal("expected the anomaly rule to deny")
	}
	line, err := FromTransaction(tx, Meta{
		Action:     "deny",
		Policy:     "buttah-cloud-prod/immich",
		PolicyKind: "WAFPolicy",
		Route:      "buttah-cloud-prod/HTTPRoute/immich",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"event":"kubewaf.block"`,
		`"action":"deny"`,
		`"policy":"buttah-cloud-prod/immich"`,
		`"policy_kind":"WAFPolicy"`,
		`"route":"buttah-cloud-prod/HTTPRoute/immich"`,
		`"host":"photos.buttah.cloud"`,
		`"method":"GET"`,
		`"path":"/immich"`,
		`"client_ip":"203.0.113.10"`,
		`"score":"5"`,
		`"threshold":"5"`,
		`"paranoia":"4"`,
		`"request_id":"req-session-a"`,
		`"schema":"v2"`,
		`"id":"942340"`,
		`"variable":"REQUEST_COOKIES:Session-A"`,
		`"paranoia":"2"`,
		`"id":"949110"`,
	} {
		if !strings.Contains(line, want) {
			t.Errorf("summary missing %s\n%s", want, line)
		}
	}
}

func TestParseEscapedQuotesFromCoraza381(t *testing.T) {
	// Composer 0.13.0 (Coraza v3.8.1) stores \" in the msg. v3.8.2 unescapes it.
	line := `{\"schema\":\"v2\",\"event\":\"kubewaf.block\",\"action\":\"deny\",\"policy\":\"ns/edge\",\"policy_kind\":\"WAFPolicy\",\"score\":\"5\",\"threshold\":\"5\",\"paranoia\":\"1\",\"matches_truncated\":\"0\"}`
	got, err := Parse(line)
	if err != nil {
		t.Fatal(err)
	}
	if got.Schema != SchemaV2 || got.Event != "kubewaf.block" || got.Policy != "ns/edge" || got.Score != "5" {
		t.Fatalf("%+v", got)
	}
	joined, err := Join([]string{line})
	if err != nil {
		t.Fatal(err)
	}
	if joined.Event != "kubewaf.block" || joined.Score != "5" {
		t.Fatalf("%+v", joined)
	}
}

func TestParseV1AndV2(t *testing.T) {
	v1 := `{"event":"kubewaf.block","action":"deny","policy":"ns/edge","policy_kind":"WAFPolicy","route":"ns","host":"h","method":"GET","path":"/","client_ip":"203.0.113.10","score":"5","threshold":"5","paranoia":"1","request_id":"r","rules":[{"id":"942340","msg":"sqli","variable":"cookie Session-A","paranoia":"2"}]}`
	got, err := Parse(v1)
	if err != nil {
		t.Fatal(err)
	}
	if got.Schema != SchemaV1 || got.Score != "5" || len(got.Rules) != 1 || got.Rules[0].Variable != "cookie Session-A" {
		t.Fatalf("%+v", got)
	}

	// url-encoded ".942340/critical:REQUEST_COOKIES:Session-A~941120/critical:REQUEST_HEADERS::path~920650/critical:TX:allow_method_override_parameter~"
	const matches = "%2e942340%2fcritical%3aREQUEST%5fCOOKIES%3aSession%2dA%7e941120%2fcritical%3aREQUEST%5fHEADERS%3a%3apath%7e920650%2fcritical%3aTX%3aallow%5fmethod%5foverride%5fparameter%7e"
	v2 := `{"schema":"v2","event":"kubewaf.block","action":"deny","policy":"ns/edge","policy_kind":"WAFPolicy","route":"ns","host":"h","method":"GET","path":"/","client_ip":"203.0.113.10","score":"10","threshold":"5","paranoia":"2","request_id":"r","scores":{"pl1":"5","pl2":"5","pl3":"0","pl4":"0"},"families":{"sqli":"5","xss":"5","rfi":"0","lfi":"0","rce":"0","php":"0","protocol":"0","session":"0"},"matches":"` + matches + `","matches_truncated":"0"}`
	got, err = Parse(v2)
	if err != nil {
		t.Fatal(err)
	}
	if got.Schema != SchemaV2 || got.Scores == nil || got.Scores.PL1 != "5" || got.Scores.PL2 != "5" || got.Families.SQLi != "5" {
		t.Fatalf("%+v", got)
	}
	if len(got.Rules) != 2 {
		t.Fatalf("rules %+v", got.Rules)
	}
	if got.Rules[0].ID != "942340" || got.Rules[0].Variable != "REQUEST_COOKIES:Session-A" || got.Rules[0].Severity != "critical" || got.Rules[0].Value != "" {
		t.Fatalf("cookie %+v", got.Rules[0])
	}
	if got.Rules[1].ID != "941120" || got.Rules[1].Variable != "REQUEST_HEADERS::path" {
		t.Fatalf("path %+v", got.Rules[1])
	}

	withValue := ".942340/critical:REQUEST_COOKIES:Session-A=in(select 1)~942340/critical:REQUEST_COOKIES:Session-A=in(select 1)~"
	rules, err := DecodeMatches(withValue)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 1 || rules[0].Value != "in(select 1)" {
		t.Fatalf("%+v", rules)
	}
}

const sessionARules = `
SecRuleEngine On
SecDebugLogLevel 0
SecAction "id:900001,phase:1,pass,nolog,setvar:tx.inbound_anomaly_score_threshold=5,setvar:tx.blocking_paranoia_level=4"
SecRule REQUEST_COOKIES:Session-A "@rx .{8}" "id:942340,phase:2,pass,log,msg:'Detects SQL comment termination',tag:'paranoia-level/2',setvar:tx.inbound_anomaly_score=+5"
SecRule TX:INBOUND_ANOMALY_SCORE "@ge 5" "id:949110,phase:2,deny,status:403,log,msg:'Inbound Anomaly Score Exceeded'"
`
