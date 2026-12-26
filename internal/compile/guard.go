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
	"path"
	"regexp"
	"strings"

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
)

var (
	// A selector is one token. Regex collections such as /^id_/ stay valid.
	// Whitespace, quotes, and a comment marker are rejected.
	selectorToken = regexp.MustCompile(`^[A-Za-z0-9_./|*^+?()\[\]{}=~!-]{1,256}$`)
	// disallowed is matched on caller-supplied directive text, not on embedded rules.
	disallowed = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])(inspectfile|setenv|setuid|setsid|exec|pause|proxy|rbl|gsblookup)(?:[^A-Za-z0-9_]|$)`)
	splitToken = regexp.MustCompile(`([A-Za-z])\\+([A-Za-z])`)
	engineOff  = regexp.MustCompile(`(?i)secruleengine\s+(?:off|detectiononly)`)
	// auditDirective matches SecAudit* so a tenant cannot turn audit on, point
	// SecAuditLog at a path, or add header and body parts around spec.logging.audit.
	auditDirective = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])secaudit[a-z0-9]*`)
	controlVar     = regexp.MustCompile(`(?i)(?:^|[.!])(tx\.(?:inbound_anomaly_score_threshold|outbound_anomaly_score_threshold|blocking_paranoia_level|detection_paranoia_level|blocking_inbound_anomaly_score|blocking_outbound_anomaly_score|detection_inbound_anomaly_score|detection_outbound_anomaly_score|inbound_anomaly_score|outbound_anomaly_score))\b`)
)

// joinContinuations undoes a trailing backslash that glues the next line on.
func joinContinuations(text string) string {
	text = strings.ReplaceAll(text, "\\\r\n", "")
	text = strings.ReplaceAll(text, "\\\n", "")
	for splitToken.MatchString(text) {
		text = splitToken.ReplaceAllString(text, "$1$2")
	}
	return text
}

func rejectDisallowed(text string) error {
	joined := joinContinuations(text)
	if disallowed.MatchString(joined) || engineOff.MatchString(joined) || auditDirective.MatchString(joined) {
		return fmt.Errorf("directive uses a disallowed operator or action")
	}
	return nil
}

func protectedTag(tag string) bool {
	t := strings.ToLower(strings.TrimSpace(tag))
	return t == "owasp_crs" || t == "anomaly-evaluation" || strings.HasPrefix(t, "paranoia-level/")
}

func controlSetvar(value string) bool {
	return controlVar.MatchString(strings.ToLower(value))
}

// ControlSetvar reports a setvar that changes anomaly thresholds or paranoia.
func ControlSetvar(value string) bool { return controlSetvar(value) }

// ProtectedTag reports a tag that selects the CRS anomaly or blocking rules.
func ProtectedTag(tag string) bool { return protectedTag(tag) }

func chainMatches(rule *seclangv1alpha1.SecRule, lines []string) error {
	if len(lines) != len(rule.Spec.Chain) {
		return fmt.Errorf("emitted rule does not match the chain")
	}
	id := fmt.Sprintf("id:%d", rule.Spec.Metadata.ID)
	if !strings.Contains(lines[0], id) {
		return fmt.Errorf("emitted rule id does not match")
	}
	token, ok := seclangv1alpha1.CanonicalOperator(rule.Spec.Chain[0].Operator.Name)
	if !ok {
		return fmt.Errorf("unknown operator")
	}
	if !strings.Contains(lines[0], "@"+token) && !strings.Contains(lines[0], "!@"+token) {
		return fmt.Errorf("emitted operator does not match")
	}
	return nil
}

// underMount reports whether name stays inside the seclang mount after cleaning.
func underMount(name string) bool {
	cleaned := path.Clean("/" + strings.TrimPrefix(name, "/"))
	mount := path.Clean(MountDir)
	return cleaned == mount || strings.HasPrefix(cleaned, mount+"/")
}
