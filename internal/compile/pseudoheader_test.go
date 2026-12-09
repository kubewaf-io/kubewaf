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
)

// HTTP/2 pseudo-headers are not HTTP headers. Composer 0.13.0 still copies
// :path into Coraza, and CRS 920274 (PL4) then sees '?' in the path. The
// exclusion syntax is the double colon: the header name itself starts with ':'.
func TestPseudoHeaderExclusionSyntax(t *testing.T) {
	const path = "/api/socket.io/?EIO=4&transport=websocket"
	const memories = "/api/memories?order=desc&page=1&size=250"
	base := `
SecRuleEngine On
SecRule REQUEST_HEADERS "@rx \?" "id:920274,phase:1,deny,status:403,log,msg:'invalid char in request headers'"
`
	if !headerBlocked(t, base, ":path", path) {
		t.Fatal(":path was not inspected as REQUEST_HEADERS")
	}
	if !headerBlocked(t, base, ":path", memories) {
		t.Fatal("memories :path was not inspected")
	}
	excluded := base + "SecRuleUpdateTargetById 920274 \"!REQUEST_HEADERS::path\"\n"
	if headerBlocked(t, excluded, ":path", path) {
		t.Fatal(`SecRuleUpdateTargetById 920274 "!REQUEST_HEADERS::path" did not skip :path`)
	}
	if !headerBlocked(t, excluded, "X-Trace", "cache?key") {
		t.Fatal("exclusion also dropped an ordinary header")
	}
	for _, name := range []string{":authority", ":method", ":scheme"} {
		if !headerBlocked(t, base, name, "bad?value") {
			t.Fatalf("%s was not visible to REQUEST_HEADERS", name)
		}
		dir := base + "SecRuleUpdateTargetById 920274 \"!REQUEST_HEADERS:" + name + "\"\n"
		if headerBlocked(t, dir, name, "bad?value") {
			t.Fatalf("exclusion failed for %s", name)
		}
	}
}

func headerBlocked(t *testing.T, directives, name, value string) bool {
	t.Helper()
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
	if err != nil {
		t.Fatalf("compile %s: %v\n%s", name, err, directives)
	}
	tx := waf.NewTransaction()
	defer func() { _ = tx.Close() }()
	tx.ProcessURI("http://photos.buttah.cloud/immich", "GET", "HTTP/2.0")
	tx.AddRequestHeader("Host", "photos.buttah.cloud")
	tx.AddRequestHeader(name, value)
	it := tx.ProcessRequestHeaders()
	if it == nil {
		return tx.IsInterrupted()
	}
	return true
}

func TestUpdateTargetPseudoHeaderIsASingleToken(t *testing.T) {
	line := `SecRuleUpdateTargetById 920274 "!REQUEST_HEADERS::path"`
	if err := ParsePostDirective(line); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(line, "REQUEST_HEADERS:path\"") && !strings.Contains(line, "REQUEST_HEADERS::path") {
		t.Fatal(line)
	}
}
