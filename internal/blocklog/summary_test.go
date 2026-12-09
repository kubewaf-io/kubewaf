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
		PolicyKind: "Protection",
		Route:      "buttah-cloud-prod/HTTPRoute/immich",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"event":"kubewaf.block"`,
		`"action":"deny"`,
		`"policy":"buttah-cloud-prod/immich"`,
		`"policy_kind":"Protection"`,
		`"route":"buttah-cloud-prod/HTTPRoute/immich"`,
		`"host":"photos.buttah.cloud"`,
		`"method":"GET"`,
		`"path":"/immich"`,
		`"client_ip":"203.0.113.10"`,
		`"score":"5"`,
		`"threshold":"5"`,
		`"paranoia":"4"`,
		`"request_id":"req-session-a"`,
		`"id":"942340"`,
		`"variable":"cookie Session-A"`,
		`"paranoia":"2"`,
		`"id":"949110"`,
	} {
		if !strings.Contains(line, want) {
			t.Errorf("summary missing %s\n%s", want, line)
		}
	}
}

const sessionARules = `
SecRuleEngine On
SecDebugLogLevel 0
SecAction "id:900001,phase:1,pass,nolog,setvar:tx.inbound_anomaly_score_threshold=5,setvar:tx.blocking_paranoia_level=4"
SecRule REQUEST_COOKIES:Session-A "@rx .{8}" "id:942340,phase:2,pass,log,msg:'Detects SQL comment termination',tag:'paranoia-level/2',setvar:tx.inbound_anomaly_score=+5"
SecRule TX:INBOUND_ANOMALY_SCORE "@ge 5" "id:949110,phase:2,deny,status:403,log,msg:'Inbound Anomaly Score Exceeded'"
`
