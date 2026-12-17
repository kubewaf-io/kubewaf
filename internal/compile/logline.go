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

	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// SummaryRuleID is the phase-5 rule that logs one JSON line when the CRS
// anomaly score reaches the threshold. 980100 is a hole in the CRS 980xxx
// correlation file. The helper ids next to it are holes too.
const SummaryRuleID = 980100

const (
	matchInitRuleID    = 980091
	scoreRuleID        = 980101
	legacyScoreRuleID  = 980102
	matchCutRuleID     = 980103
	matchEncodeRuleID  = 980104
	matchTruncRuleID   = 980105
	hostRawRuleID      = 980110
	hostEncodeRuleID   = 980111
	methodRawRuleID    = 980112
	methodEncodeRuleID = 980113
	pathRawRuleID      = 980114
	pathEncodeRuleID   = 980115
	ipRawRuleID        = 980116
	ipEncodeRuleID     = 980117
	reqRawRuleID       = 980118
	reqEncodeRuleID    = 980119
)

// matchCaptureChunks is how many RE2 atoms we use to bound the match list.
// Go's regexp rejects a single repetition above 1000, and Coraza uses that engine.
const matchCaptureChunks = 4

const phase5Quiet = "phase:5,pass,nolog,t:none"

// matchIDRanges are CRS 4.25 detection ids. Each range starts at x100 so the
// paranoia-gate rules (xx011-xx018) and the 941010 filename control are left
// alone. 949xxx and 959xxx only evaluate the score; 980xxx is correlation.
const matchIDRanges = "911100-911999 913100-913999 920100-920999 921100-921999 922100-922999 " +
	"930100-930999 931100-931999 932100-932999 933100-933999 934100-934999 " +
	"941100-941999 942100-942999 943100-943999 944100-944999 " +
	"950100-950999 951100-951999 952100-952999 953100-953999 954100-954999 955100-955999 956100-956999"

func appendLogging(before, after []string, in Input, engine string) ([]string, []string, error) {
	debugLine, err := debugLogDirective(in.Policy.Logging)
	if err != nil {
		return nil, nil, err
	}
	before = append([]string{debugLine}, before...)
	if engine == "Off" {
		return before, after, nil
	}
	before = append(before, matchStateInit())
	lines, err := blockSummaryRules(in, engine)
	if err != nil {
		return nil, nil, err
	}
	return before, append(after, lines...), nil
}

func debugLogDirective(spec *wafv1alpha1.LoggingSpec) (string, error) {
	level := "Normal"
	if spec != nil && spec.Level != "" {
		level = spec.Level
	}
	switch level {
	case "Normal":
		// SecDebugLogLevel 0 is Coraza LevelNoLog. That drops the Warn events
		// emitted when a CRS macro such as %{tx.942130_matched_var_name} misses.
		return "SecDebugLogLevel 0", nil
	case "Debug":
		// Level 4 is Coraza Debug, which includes Warn.
		return "SecDebugLogLevel 4", nil
	default:
		return "", fmt.Errorf("logging.level must be Normal or Debug")
	}
}

func matchStateInit() string {
	return fmt.Sprintf(
		`SecAction "id:%d,phase:1,pass,nolog,t:none,setvar:tx.kw=.,setvar:tx.kw_enc=.,setvar:tx.kw_truncated=0"`,
		matchInitRuleID,
	)
}

func blockSummaryRules(in Input, engine string) ([]string, error) {
	event, action := "kubewaf.block", "deny"
	if engine == modeDetectionOnly {
		event, action = "kubewaf.detect", "detect"
	}
	kind := in.SummaryKind
	if kind == "" {
		kind = "WAFPolicy"
	}
	values := in.Policy.Logging != nil && in.Policy.Logging.MatchedValues
	// A missing TX key expands to the key name, not the empty string. The dot
	// sentinel makes the first append a real value so later rules concatenate.
	record := "%{rule.id}/%{rule.severity}:%{matched_var_name}~"
	if values {
		record = "%{rule.id}/%{rule.severity}:%{matched_var_name}=%{matched_var}~"
	}
	capture := `SecRuleUpdateActionById ` + matchIDRanges + ` "setvar:tx.kw=%{tx.kw}` + record + `"`
	// Four {0,1000} atoms cover 4000 characters. A trailing dot on the
	// truncation check means "longer than what the cut keeps".
	cut := "@rx ^(" + strings.Repeat(".{0,1000}", matchCaptureChunks) + ")"
	overflow := "@rx ^" + strings.Repeat(".{1000}", matchCaptureChunks) + "."
	// The list grows with the JSON parts, so the initial size is not the capacity.
	lines := []string{ //nolint:prealloc
		encodeClientField(hostRawRuleID, hostEncodeRuleID, "REQUEST_HEADERS.Host", "kw_host"),
		encodeClientField(methodRawRuleID, methodEncodeRuleID, "REQUEST_METHOD", "kw_method"),
		encodeClientField(pathRawRuleID, pathEncodeRuleID, "REQUEST_FILENAME", "kw_path"),
		encodeClientField(ipRawRuleID, ipEncodeRuleID, "REMOTE_ADDR", "kw_ip"),
		encodeClientField(reqRawRuleID, reqEncodeRuleID, "REQUEST_HEADERS.x-request-id", "kw_reqid"),
		capture,
		// CRS 4.25 sums pl1-pl4 into blocking_inbound_anomaly_score. The old
		// name inbound_anomaly_score is not set. Keep it as a fallback for a
		// policy that scores without CRS.
		fmt.Sprintf(`SecRule TX:BLOCKING_INBOUND_ANOMALY_SCORE "@ge %%{TX.inbound_anomaly_score_threshold}" "id:%d,%s,setvar:tx.kubewaf_score=%%{TX.BLOCKING_INBOUND_ANOMALY_SCORE}"`, scoreRuleID, phase5Quiet),
		fmt.Sprintf(`SecRule TX:INBOUND_ANOMALY_SCORE "@ge %%{TX.inbound_anomaly_score_threshold}" "id:%d,%s,setvar:tx.kubewaf_score=%%{TX.INBOUND_ANOMALY_SCORE}"`, legacyScoreRuleID, phase5Quiet),
		fmt.Sprintf(`SecRule TX:KW "%s" "id:%d,%s,setvar:tx.kw_truncated=1"`, overflow, matchTruncRuleID, phase5Quiet),
		fmt.Sprintf(`SecRule TX:KW "%s" "id:%d,%s,capture,setvar:tx.kw_cut=%%{TX.1}"`, cut, matchCutRuleID, phase5Quiet),
		fmt.Sprintf(`SecRule TX:KW_CUT "@rx ^[\s\S]+" "id:%d,%s,t:urlEncode,capture,setvar:tx.kw_enc=%%{TX.0}"`, matchEncodeRuleID, phase5Quiet),
	}
	// Coraza's error log keeps 280 bytes of msg. Each part is one JSON object
	// under that limit. blocklog.Join puts the parts back together.
	parts, err := summaryParts(event, action, in.Policy.Namespace+"/"+in.Policy.Name, kind, routeLabel(in.Policy.Namespace, in.Policy.TargetRefs))
	if err != nil {
		return nil, err
	}
	lines = append(lines, parts...)
	return lines, nil
}

// corazaMsgLimit is MatchedRule.writeDetails maxSizeLogMessage. Coraza v3.8.2
// still cuts a logged msg at 280 bytes, same as v3.8.1.
const corazaMsgLimit = 280

// escapeActionQuotes escapes " inside a double-quoted SecLang action argument.
// Coraza v3.8.2 ends that argument at the first unescaped quote, then turns
// \" back into " in the action value, so the logged msg stays JSON. Length
// checks use the unescaped msg, which is what v3.8.2 stores.
func escapeActionQuotes(s string) string {
	return strings.ReplaceAll(s, `"`, `\"`)
}

const (
	logPartStart = 980120
	logPartEnd   = 980169
)

func summaryParts(event, action, policy, kind, route string) ([]string, error) {
	next := logPartStart
	take := func() (int, error) {
		if next > logPartEnd {
			return 0, fmt.Errorf("block summary needs more rule ids than the open range")
		}
		id := next
		next++
		return id, nil
	}
	var lines []string
	add := func(msg string) error {
		if strings.ContainsAny(msg, "'\n\r") {
			return fmt.Errorf("block summary message cannot contain an apostrophe or newline")
		}
		id, err := take()
		if err != nil {
			return err
		}
		msg = fmt.Sprintf(`{"schema":"v2","part":%d,%s}`, id, msg)
		if logLen(msg, 0) > corazaMsgLimit {
			return fmt.Errorf("block summary part is %d bytes", logLen(msg, 0))
		}
		lines = append(lines, fmt.Sprintf(
			`SecRule TX:KUBEWAF_SCORE "@rx ^[0-9]+$" "id:%d,phase:5,pass,log,t:none,msg:'%s'"`,
			id, escapeActionQuotes(msg)))
		return nil
	}
	core := fmt.Sprintf(
		`{"schema":"v2","part":%d,"event":"%s","action":"%s","policy_kind":"%s","score":"%%{TX.kubewaf_score}","threshold":"%%{TX.inbound_anomaly_score_threshold}","paranoia":"%%{TX.blocking_paranoia_level}","matches_truncated":"%%{TX.kw_truncated}"}`,
		SummaryRuleID, event, action, kind)
	// The first part keeps the stable id the log readers already look for.
	if len(core) > corazaMsgLimit || strings.ContainsAny(core, "'\n\r") {
		return nil, fmt.Errorf("block summary core does not fit the log limit")
	}
	lines = append(lines, fmt.Sprintf(
		`SecRule TX:KUBEWAF_SCORE "@rx ^[0-9]+$" "id:%d,phase:5,pass,log,t:none,severity:NOTICE,msg:'%s'"`,
		SummaryRuleID, escapeActionQuotes(core)))
	if err := add(`"scores":{"pl1":"%{TX.inbound_anomaly_score_pl1}","pl2":"%{TX.inbound_anomaly_score_pl2}","pl3":"%{TX.inbound_anomaly_score_pl3}","pl4":"%{TX.inbound_anomaly_score_pl4}"}`); err != nil {
		return nil, err
	}
	if err := add(`"families":{"sqli":"%{TX.sql_injection_score}","xss":"%{TX.xss_score}","rfi":"%{TX.rfi_score}","lfi":"%{TX.lfi_score}","rce":"%{TX.rce_score}","php":"%{TX.php_injection_score}","protocol":"%{TX.http_violation_score}","session":"%{TX.session_fixation_score}"}`); err != nil {
		return nil, err
	}
	if err := addChunks(&lines, take, "policy", policy, 100); err != nil {
		return nil, err
	}
	if err := addChunks(&lines, take, "route", route, 100); err != nil {
		return nil, err
	}
	for _, field := range []struct{ key, tx string }{
		{"host", "kw_host"},
		{"method", "kw_method"},
		{"path", "kw_path"},
		{"client_ip", "kw_ip"},
		{"request_id", "kw_reqid"},
	} {
		if err := addTXChunks(&lines, take, field.key, field.tx, 100, 4); err != nil {
			return nil, err
		}
	}
	if err := addTXChunks(&lines, take, "matches", "kw_enc", 200, 20); err != nil {
		return nil, err
	}
	return lines, nil
}

func addChunks(lines *[]string, take func() (int, error), field, value string, width int) error {
	if value == "" {
		value = ""
	}
	for i := 0; i < len(value) || i == 0; i += width {
		end := i + width
		if end > len(value) {
			end = len(value)
		}
		chunk := ""
		if value != "" {
			chunk = value[i:end]
		}
		id, err := take()
		if err != nil {
			return err
		}
		msg := fmt.Sprintf(`{"schema":"v2","part":%d,"%s":"%s"}`, id, field, chunk)
		if len(msg) > corazaMsgLimit || strings.ContainsAny(msg, "'\n\r\\") {
			return fmt.Errorf("block summary %s part does not fit", field)
		}
		*lines = append(*lines, fmt.Sprintf(
			"SecRule TX:KUBEWAF_SCORE \"@rx ^[0-9]+$\" \"id:%d,phase:5,pass,log,t:none,msg:'%s'\"",
			id, escapeActionQuotes(msg)))
		if value == "" {
			break
		}
	}
	return nil
}

func addTXChunks(lines *[]string, take func() (int, error), field, tx string, width, count int) error {
	for n := 0; n < count; n++ {
		id, err := take()
		if err != nil {
			return err
		}
		msg := fmt.Sprintf(`{"schema":"v2","part":%d,"%s":"%%{TX.1}"}`, id, field)
		if logLen(msg, width) > corazaMsgLimit {
			return fmt.Errorf("block summary %s part does not fit", field)
		}
		skip := skipPrefix(n * width)
		*lines = append(*lines, fmt.Sprintf(
			"SecRule TX:%s \"@rx ^%s(.{0,%d})\" \"id:%d,phase:5,pass,log,t:none,capture,msg:'%s',chain\"\nSecRule TX:KUBEWAF_SCORE \"@rx ^[0-9]+$\" \"t:none\"",
			strings.ToUpper(tx), skip, width, id, escapeActionQuotes(msg)))
	}
	return nil
}

// logLen estimates the expanded msg. Numeric TX macros become five digits.
// %{TX.1} becomes width bytes, the chunk the regex keeps.
func skipPrefix(n int) string {
	var b strings.Builder
	for n >= 1000 {
		b.WriteString(".{1000}")
		n -= 1000
	}
	if n > 0 {
		fmt.Fprintf(&b, ".{%d}", n)
	}
	return b.String()
}

func logLen(msg string, captureWidth int) int {
	n := len(msg)
	if captureWidth > 0 {
		token := "%{TX.1}"
		if strings.Contains(msg, token) {
			n = n - len(token) + captureWidth
		}
	}
	for _, token := range []string{
		"%{TX.kubewaf_score}", "%{TX.inbound_anomaly_score_threshold}", "%{TX.blocking_paranoia_level}", "%{TX.kw_truncated}",
		"%{TX.inbound_anomaly_score_pl1}", "%{TX.inbound_anomaly_score_pl2}", "%{TX.inbound_anomaly_score_pl3}", "%{TX.inbound_anomaly_score_pl4}",
		"%{TX.sql_injection_score}", "%{TX.xss_score}", "%{TX.rfi_score}", "%{TX.lfi_score}", "%{TX.rce_score}",
		"%{TX.php_injection_score}", "%{TX.http_violation_score}", "%{TX.session_fixation_score}",
	} {
		if strings.Contains(msg, token) {
			n = n - len(token) + 5
		}
	}
	return n
}

func encodeClientField(rawID, encID int, macro, name string) string {
	return fmt.Sprintf("SecAction \"id:%d,phase:5,pass,nolog,setvar:tx.%s_raw=%%{%s}\"\nSecRule TX:%s_raw \"@rx ^[\\s\\S]*$\" \"id:%d,phase:5,pass,nolog,t:urlEncode,capture,setvar:tx.%s=%%{TX.0}\"",
		rawID, name, macro, name, encID, name)
}

func routeLabel(namespace string, refs []gatewayv1.LocalPolicyTargetReference) string {
	if len(refs) == 0 {
		return namespace
	}
	parts := make([]string, 0, len(refs))
	for _, ref := range refs {
		kind := string(ref.Kind)
		if kind == "" {
			kind = "Gateway"
		}
		parts = append(parts, namespace+"/"+kind+"/"+string(ref.Name))
	}
	return strings.Join(parts, ",")
}
