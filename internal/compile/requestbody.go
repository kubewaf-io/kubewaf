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

	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
)

const (
	// RequestBodyExceptionRuleIDBase is the first generated id for a
	// requestBodyAccessExceptions entry. The span sits below the matched
	// Exclusion range at 989000 and above the 980xxx operator range.
	RequestBodyExceptionRuleIDBase = 988000
	requestBodyExceptionRuleIDSpan = 16
)

// RequestBodyExceptionRuleID is the phase-1 id for the exception at index.
func RequestBodyExceptionRuleID(index int) int {
	return RequestBodyExceptionRuleIDBase + index
}

// ValidateWAFPolicySpec checks requestBodyAccessExceptions shape that CEL
// cannot see: path regex compilation, and a match that names a path or method.
// It also checks logging.audit when the CRD defaulting webhook is not in the path.
func ValidateWAFPolicySpec(spec *wafv1alpha1.WAFPolicySpec) error {
	if spec == nil {
		return fmt.Errorf("nil WAFPolicy spec")
	}
	if err := validateAudit(spec.Logging); err != nil {
		return err
	}
	return validateRequestBodyAccessExceptions(spec.RequestBodyAccessExceptions)
}

func validateRequestBodyAccessExceptions(items []wafv1alpha1.RequestBodyAccessException) error {
	if len(items) > requestBodyExceptionRuleIDSpan {
		return fmt.Errorf("at most %d requestBodyAccessExceptions", requestBodyExceptionRuleIDSpan)
	}
	for i, item := range items {
		if item.Reason == "" {
			return fmt.Errorf("requestBodyAccessExceptions[%d]: reason is required", i)
		}
		if len(item.Match.Paths) == 0 && len(item.Match.Methods) == 0 {
			return fmt.Errorf("requestBodyAccessExceptions[%d]: match sets a path or a method", i)
		}
		if err := validateMatch(&item.Match); err != nil {
			return fmt.Errorf("requestBodyAccessExceptions[%d]: %w", i, err)
		}
	}
	return nil
}

func requestBodyAccessOn(spec wafv1alpha1.WAFPolicySpec) bool {
	return spec.RequestBodyAccess == nil || *spec.RequestBodyAccess
}

// compileRequestBodyAccessExceptions renders Early phase-1 rules.
// When request body access is already off, the list is a no-op.
func compileRequestBodyAccessExceptions(spec wafv1alpha1.WAFPolicySpec) ([]string, error) {
	if err := validateRequestBodyAccessExceptions(spec.RequestBodyAccessExceptions); err != nil {
		return nil, err
	}
	if !requestBodyAccessOn(spec) || len(spec.RequestBodyAccessExceptions) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(spec.RequestBodyAccessExceptions))
	for i, item := range spec.RequestBodyAccessExceptions {
		text, err := matchedCtlRule(RequestBodyExceptionRuleID(i), &item.Match, "ctl:requestBodyAccess=off")
		if err != nil {
			return nil, fmt.Errorf("requestBodyAccessExceptions[%d]: %w", i, err)
		}
		out = append(out, text)
	}
	return out, nil
}
