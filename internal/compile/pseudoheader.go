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

import "strings"

// pseudoHeaderExclusion drops HTTP/2 pseudo-headers from every CRS rule.
// Composer copies :path, :authority, :method, and :scheme into REQUEST_HEADERS.
// CRS 4.25 rule 941120 (paranoia 1) inspects that collection, so a thumbnail
// query such as c=on... is an XSS event handler even after ARGS:c is excluded.
// :authority is already copied to the Host header by Composer.
const pseudoHeaderExclusion = `SecRuleUpdateTargetByTag OWASP_CRS "!REQUEST_HEADERS::path|!REQUEST_HEADERS::authority|!REQUEST_HEADERS::method|!REQUEST_HEADERS::scheme"`

func appendPseudoHeaderExclusion(after []string) []string {
	for _, line := range after {
		if strings.Contains(line, "Include @owasp_crs/") {
			return append(after, pseudoHeaderExclusion)
		}
	}
	return after
}
