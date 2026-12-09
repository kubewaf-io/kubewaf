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

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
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
	debugLine, err := debugLogDirective(in.Policy.Spec.Logging)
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

func debugLogDirective(spec *seclangv1alpha1.LoggingSpec) (string, error) {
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
	if engine == "DetectionOnly" {
		event, action = "kubewaf.detect", "detect"
	}
	kind := in.SummaryKind
	if kind == "" {
		kind = "SecLangPolicy"
	}
	values := in.Policy.Spec.Logging != nil && in.Policy.Spec.Logging.MatchedValues
	msg := summaryMessage(event, action, in.Policy.Namespace+"/"+in.Policy.Name, kind, routeLabel(in.Policy.Namespace, in.Policy.Spec))
	// The action list is not unescaped. The JSON stays inside single quotes, so
	// its double quotes are fine. An apostrophe would close that quoting.
	if strings.ContainsAny(msg, "'\n\r") {
		return nil, fmt.Errorf("block summary message cannot contain an apostrophe or newline")
	}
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
	lines := []string{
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
		fmt.Sprintf(`SecRule TX:KUBEWAF_SCORE "@rx ^[0-9]+$" "id:%d,phase:5,pass,log,t:none,severity:NOTICE,msg:'%s'"`, SummaryRuleID, msg),
	}
	return lines, nil
}

func summaryMessage(event, action, policy, kind, route string) string {
	return `{"schema":"v2","event":"` + event + `","action":"` + action + `","policy":"` + policy +
		`","policy_kind":"` + kind + `","route":"` + route +
		`","host":"%{TX.kw_host}","method":"%{TX.kw_method}","path":"%{TX.kw_path}","client_ip":"%{TX.kw_ip}","score":"%{TX.kubewaf_score}","threshold":"%{TX.inbound_anomaly_score_threshold}","paranoia":"%{TX.blocking_paranoia_level}","request_id":"%{TX.kw_reqid}","scores":{"pl1":"%{TX.inbound_anomaly_score_pl1}","pl2":"%{TX.inbound_anomaly_score_pl2}","pl3":"%{TX.inbound_anomaly_score_pl3}","pl4":"%{TX.inbound_anomaly_score_pl4}"},"families":{"sqli":"%{TX.sql_injection_score}","xss":"%{TX.xss_score}","rfi":"%{TX.rfi_score}","lfi":"%{TX.lfi_score}","rce":"%{TX.rce_score}","php":"%{TX.php_injection_score}","protocol":"%{TX.http_violation_score}","session":"%{TX.session_fixation_score}"},"matches":"%{TX.kw_enc}","matches_truncated":"%{TX.kw_truncated}"}`
}

func encodeClientField(rawID, encID int, macro, name string) string {
	return fmt.Sprintf("SecAction \"id:%d,phase:5,pass,nolog,setvar:tx.%s_raw=%%{%s}\"\nSecRule TX:%s_raw \"@rx ^[\\s\\S]*$\" \"id:%d,phase:5,pass,nolog,t:urlEncode,capture,setvar:tx.%s=%%{TX.0}\"",
		rawID, name, macro, name, encID, name)
}

func routeLabel(namespace string, spec seclangv1alpha1.SecLangPolicySpec) string {
	if len(spec.TargetRefs) == 0 {
		return namespace
	}
	parts := make([]string, 0, len(spec.TargetRefs))
	for _, ref := range spec.TargetRefs {
		kind := string(ref.Kind)
		if kind == "" {
			kind = "Gateway"
		}
		parts = append(parts, namespace+"/"+kind+"/"+string(ref.Name))
	}
	return strings.Join(parts, ",")
}
