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
	"regexp"

	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
)

const (
	auditEngineOff          = "Off"
	auditEngineRelevantOnly = "RelevantOnly"
	auditEngineOn           = "On"
)

// auditPartsPattern allows A, H, K, and Z. Composer 0.18 logs a record as ids
// only when parts include B, C, D, E, F, G, I, or J.
var auditPartsPattern = regexp.MustCompile(`^[AHKZ]+$`)

func validateAudit(logging *wafv1alpha1.LoggingSpec) error {
	if logging == nil || logging.Audit == nil {
		return nil
	}
	_, err := AuditDirectives(logging.Audit.Engine, logging.Audit.Parts)
	return err
}

func auditFromLogging(logging *wafv1alpha1.LoggingSpec) (engine, parts string) {
	if logging == nil || logging.Audit == nil {
		return "", ""
	}
	return logging.Audit.Engine, logging.Audit.Parts
}

func metricsFromSpec(spec *wafv1alpha1.MetricsSpec) (ruleMatches, matchedRulesMetadata bool) {
	if spec == nil {
		return false, false
	}
	return spec.RuleMatches, spec.MatchedRulesMetadata
}

// AuditDirectives returns the SecAudit* lines for one policy.
// Off or unset returns nil so composer before 0.18 never sees SecAuditLogType envoy.
// RelevantOnly leaves @coraza.conf's SecAuditLogRelevantStatus in place:
// "^(?:(5|4)(0|1)[0-9])$", status 400-419 and 500-519. A matched rule with the
// auditlog action still marks the transaction, which is the Coraza default.
func AuditDirectives(engine, parts string) ([]string, error) {
	switch engine {
	case "", auditEngineOff:
		if parts != "" {
			if err := validateAuditParts(parts); err != nil {
				return nil, err
			}
		}
		return nil, nil
	case auditEngineRelevantOnly, auditEngineOn:
	default:
		return nil, fmt.Errorf("logging.audit.engine must be Off, RelevantOnly, or On")
	}
	lines := []string{
		"SecAuditEngine " + engine,
		"SecAuditLogType envoy",
	}
	if parts != "" {
		if err := validateAuditParts(parts); err != nil {
			return nil, err
		}
		lines = append(lines, "SecAuditLogParts "+parts)
	}
	return lines, nil
}

func validateAuditParts(parts string) error {
	if !auditPartsPattern.MatchString(parts) {
		return fmt.Errorf("logging.audit.parts allows only A, H, K, and Z")
	}
	return nil
}
