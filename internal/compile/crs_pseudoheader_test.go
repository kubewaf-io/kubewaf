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
	"strconv"
	"strings"
	"testing"

	crs4 "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
)

// Immich thumbnail whose cache key starts with "on". The asset id stands in
// for the "..." Kevin omitted. CRS 4.25 rule 941120 (paranoia 1, XSS event
// handler) matches "=on...=&" inside REQUEST_HEADERS::path. The argument
// value itself has no character before "on", so the rule does not match ARGS:c.
const thumbnailPath = "/api/assets/0f8c2a6e-4b1d-4e7a-9c33-1b2d3e4f5a6b/thumbnail?size=thumbnail&c=onUJHghWlwdoiIiHeIWHeGiIJZBvBLg=&edited=true"

// The exclusion Kevin was given. It must parse against CRS 4.25 and stop 941120
// from reading the :path pseudo-header.
const pathExclusionWorkaround = `SecRuleUpdateTargetByTag OWASP_CRS "!REQUEST_HEADERS::path"`

func TestThumbnailPseudoHeaderMatches941120AtParanoia1(t *testing.T) {
	plain, blocked := crsMatch(t, crsDirectives(""), thumbnailPath, ":path", thumbnailPath)
	if !blocked || !strings.Contains(plain, "941120") || !strings.Contains(plain, "REQUEST_HEADERS::path") {
		t.Fatalf("941120 did not block on :path at paranoia 1:\n%s", plain)
	}

	// Excluding the query argument leaves the same URL in the pseudo-header.
	argsOnly := crsDirectives(`SecRuleUpdateTargetById 941120 "!ARGS:c|!ARGS_NAMES:c"`)
	bypassed, stillBlocked := crsMatch(t, argsOnly, thumbnailPath, ":path", thumbnailPath)
	if !stillBlocked || !strings.Contains(bypassed, "941120") || !strings.Contains(bypassed, "REQUEST_HEADERS::path") {
		t.Fatalf("ARGS exclusion also covered :path:\n%s", bypassed)
	}

	workaround := crsDirectives(pathExclusionWorkaround)
	headerGone, blocked := crsMatch(t, workaround, thumbnailPath, ":path", thumbnailPath)
	if blocked || strings.Contains(headerGone, "941120") || strings.Contains(headerGone, "REQUEST_HEADERS::path") {
		t.Fatalf("%s did not stop 941120:\n%s", pathExclusionWorkaround, headerGone)
	}

	emitted, blocked := crsMatch(t, crsDirectives(pseudoHeaderExclusion), thumbnailPath, ":path", thumbnailPath)
	if blocked || strings.Contains(emitted, "941120") {
		t.Fatalf("emitted exclusion did not stop 941120:\n%s", emitted)
	}

	// A real header with the same bytes is still inspected.
	ordinary, blocked := crsMatch(t, workaround, "/album", "X-Trace", "=onUJHghWlwdoiIiHeIWHeGiIJZBvBLg=&")
	if !blocked || !strings.Contains(ordinary, "941120") || !strings.Contains(ordinary, "REQUEST_HEADERS:X-Trace") {
		t.Fatalf("path exclusion dropped an ordinary header:\n%s", ordinary)
	}
}

func crsDirectives(extra string) string {
	lines := []string{
		"SecRuleEngine On",
		"SecRequestBodyAccess On",
		"Include @crs-setup.conf.example",
		"Include @owasp_crs/*.conf",
		`SecAction "id:900991,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=1,setvar:tx.detection_paranoia_level=1"`,
	}
	if extra != "" {
		lines = append(lines, extra)
	}
	return strings.Join(lines, "\n") + "\n"
}

// crsMatch loads CRS 4.25 and returns the id and log data of every matched rule.
// uriPath is what Composer would pass to ProcessURI. header is added on top,
// the way OnRequestHeaders copies every Envoy header, including :path.
func crsMatch(t *testing.T, directives, uriPath, header, value string) (string, bool) {
	t.Helper()
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(crs4.FS).WithDirectives(directives))
	if err != nil {
		t.Fatalf("CRS 4.25 load: %v", err)
	}
	tx := waf.NewTransaction()
	defer func() { _ = tx.Close() }()
	tx.ProcessURI("https://photos.buttah.cloud"+uriPath, "GET", "HTTP/2.0")
	tx.AddRequestHeader("Host", "photos.buttah.cloud")
	tx.AddRequestHeader(":authority", "photos.buttah.cloud")
	tx.AddRequestHeader(":method", "GET")
	tx.AddRequestHeader(":scheme", "https")
	tx.AddRequestHeader(header, value)
	tx.ProcessRequestHeaders()
	if _, err := tx.ProcessRequestBody(); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, m := range tx.MatchedRules() {
		b.WriteString(strconv.Itoa(m.Rule().ID()))
		b.WriteByte(' ')
		b.WriteString(m.Data())
		b.WriteByte('\n')
	}
	return b.String(), tx.IsInterrupted()
}
