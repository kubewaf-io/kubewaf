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
// anomaly score reaches the threshold. 980100 is outside the CRS id ranges.
const SummaryRuleID = 980100

func appendLogging(before, after []string, in Input, engine string) ([]string, []string, error) {
	debugLine, err := debugLogDirective(in.Policy.Spec.Logging)
	if err != nil {
		return nil, nil, err
	}
	before = append([]string{debugLine}, before...)
	if engine == "Off" {
		return before, after, nil
	}
	line, err := blockSummaryRule(in, engine)
	if err != nil {
		return nil, nil, err
	}
	return before, append(after, line), nil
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

func blockSummaryRule(in Input, engine string) (string, error) {
	event, action := "kubewaf.block", "deny"
	if engine == "DetectionOnly" {
		event, action = "kubewaf.detect", "detect"
	}
	kind := in.SummaryKind
	if kind == "" {
		kind = "SecPolicy"
	}
	msg := fmt.Sprintf(
		`{"event":"%s","action":"%s","policy":"%s/%s","policy_kind":"%s","route":"%s","host":"%%{REQUEST_HEADERS.Host}","method":"%%{REQUEST_METHOD}","path":"%%{REQUEST_FILENAME}","client_ip":"%%{REMOTE_ADDR}","score":"%%{TX.inbound_anomaly_score}","threshold":"%%{TX.inbound_anomaly_score_threshold}","paranoia":"%%{TX.blocking_paranoia_level}","request_id":"%%{REQUEST_HEADERS.x-request-id}"}`,
		event, action, in.Policy.Namespace, in.Policy.Name, kind, routeLabel(in.Policy.Namespace, in.Policy.Spec),
	)
	// The action list is not unescaped, so the JSON stays inside single quotes.
	// quoteActionValue rejects a double quote; this value is built here and has none of the shapes that split an action list.
	if strings.ContainsAny(msg, "'\n\r") {
		return "", fmt.Errorf("block summary message cannot contain an apostrophe or newline")
	}
	return fmt.Sprintf(
		`SecRule TX:INBOUND_ANOMALY_SCORE "@ge %%{TX.inbound_anomaly_score_threshold}" "id:%d,phase:5,pass,log,severity:NOTICE,msg:'%s'"`,
		SummaryRuleID, msg,
	), nil
}

func routeLabel(namespace string, spec seclangv1alpha1.SecPolicySpec) string {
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
