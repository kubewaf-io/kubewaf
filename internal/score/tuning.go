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

package score

import (
	"math"
	"strconv"
	"strings"

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
)

// tuningFindings charges settings that are looser than the CRS 4.25 defaults.
// A stricter value costs nothing. Unset fields are the CRS default.
func tuningFindings(crs *seclangv1alpha1.CRSSpec) []wafv1alpha1.Finding {
	if crs == nil {
		return nil
	}
	var out []wafv1alpha1.Finding
	out = append(out, thresholdFinding("inbound anomaly threshold", crs.InboundAnomalyThreshold, Weights.DefaultInbound)...)
	out = append(out, thresholdFinding("outbound anomaly threshold", crs.OutboundAnomalyThreshold, Weights.DefaultOutbound)...)
	out = append(out, samplingFinding(crs.SamplingPercentage)...)
	out = append(out, methodFindings(crs.AllowedMethods)...)
	out = append(out, omittedFinding("restricted extensions", crs.RestrictedExtensions, Weights.DefaultExtensions, dotted)...)
	out = append(out, omittedFinding("restricted headers basic", crs.RestrictedHeadersBasic, Weights.DefaultHeadersBasic, slashed)...)
	out = append(out, omittedFinding("restricted headers extended", crs.RestrictedHeadersExtended, Weights.DefaultHeadersExtended, slashed)...)
	out = append(out, argFindings(crs.ArgLimits)...)
	out = append(out, fileFindings(crs.FileLimits)...)
	out = append(out, anomalyFindings(crs.AnomalyScores)...)
	if crs.SkipResponseAnalysis != nil && *crs.SkipResponseAnalysis {
		out = append(out, penalty(Weights.SkipResponse, "skip response analysis"))
	}
	if crs.AllowMethodOverrideParameter != nil && *crs.AllowMethodOverrideParameter {
		out = append(out, penalty(Weights.MethodOverride, "allow method override parameter"))
	}
	return out
}

func thresholdFinding(name string, value *int32, baseline int) []wafv1alpha1.Finding {
	if value == nil {
		return nil
	}
	points := thresholdPoints(int(*value), baseline)
	if points == 0 {
		return nil
	}
	return []wafv1alpha1.Finding{penalty(points, name+" "+strconv.Itoa(int(*value)))}
}

func thresholdPoints(value, baseline int) int {
	if value <= baseline {
		return 0
	}
	over := value - baseline
	switch {
	case over <= Weights.ThresholdNearOver:
		return Weights.ThresholdNear
	case over <= Weights.ThresholdMidOver:
		return Weights.ThresholdMid
	default:
		return Weights.ThresholdFar
	}
}

func samplingFinding(value *int32) []wafv1alpha1.Finding {
	if value == nil || *value >= 100 {
		return nil
	}
	points := int(math.Round(float64(100-*value) / float64(Weights.SamplingDivisor)))
	if points == 0 {
		return nil
	}
	return []wafv1alpha1.Finding{penalty(points, "sampling percentage "+strconv.Itoa(int(*value)))}
}

func methodFindings(methods []string) []wafv1alpha1.Finding {
	var out []wafv1alpha1.Finding
	for _, method := range methods {
		if method == "TRACE" || method == "CONNECT" {
			out = append(out, penalty(Weights.RiskyMethod, "allowed method "+method))
		}
	}
	return out
}

func omittedFinding(name string, set, defaults []string, norm func(string) string) []wafv1alpha1.Finding {
	if len(set) == 0 {
		return nil
	}
	have := map[string]struct{}{}
	for _, item := range set {
		have[norm(item)] = struct{}{}
	}
	missing := 0
	for _, item := range defaults {
		if _, ok := have[item]; !ok {
			missing++
		}
	}
	if missing > Weights.OmittedCap {
		missing = Weights.OmittedCap
	}
	if missing == 0 {
		return nil
	}
	return []wafv1alpha1.Finding{penalty(missing*Weights.OmittedEntry, name+" omits "+strconv.Itoa(missing)+" CRS defaults")}
}

func argFindings(limits *seclangv1alpha1.ArgLimits) []wafv1alpha1.Finding {
	if limits == nil {
		return nil
	}
	out := make([]wafv1alpha1.Finding, 0, 4)
	out = append(out, raised(limits.MaxNumArgs, Weights.ExampleMaxNumArgs, "maxNumArgs")...)
	out = append(out, raised(limits.ArgNameLength, Weights.ExampleArgNameLength, "argNameLength")...)
	out = append(out, raised(limits.ArgLength, Weights.ExampleArgLength, "argLength")...)
	out = append(out, raised(limits.TotalArgLength, Weights.ExampleTotalArgLength, "totalArgLength")...)
	return out
}

func fileFindings(limits *seclangv1alpha1.FileLimits) []wafv1alpha1.Finding {
	if limits == nil {
		return nil
	}
	out := make([]wafv1alpha1.Finding, 0, 2)
	out = append(out, raised(limits.MaxFileSize, Weights.ExampleMaxFileSize, "maxFileSize")...)
	out = append(out, raised(limits.CombinedFileSizes, Weights.ExampleCombinedFiles, "combinedFileSizes")...)
	return out
}

func raised(value *int32, example int, name string) []wafv1alpha1.Finding {
	if value == nil || int(*value) <= example {
		return nil
	}
	return []wafv1alpha1.Finding{penalty(Weights.RaisedLimit, name+" above "+strconv.Itoa(example))}
}

func anomalyFindings(scores *seclangv1alpha1.AnomalyScores) []wafv1alpha1.Finding {
	if scores == nil {
		return nil
	}
	out := make([]wafv1alpha1.Finding, 0, 4)
	out = append(out, lowScore(scores.Critical, Weights.DefaultCritical, "critical anomaly score")...)
	out = append(out, lowScore(scores.Error, Weights.DefaultError, "error anomaly score")...)
	out = append(out, lowScore(scores.Warning, Weights.DefaultWarning, "warning anomaly score")...)
	out = append(out, lowScore(scores.Notice, Weights.DefaultNotice, "notice anomaly score")...)
	return out
}

func lowScore(value *int32, baseline int, name string) []wafv1alpha1.Finding {
	if value == nil || int(*value) >= baseline {
		return nil
	}
	return []wafv1alpha1.Finding{penalty(Weights.LowAnomalyScore, name+" "+strconv.Itoa(int(*value)))}
}

func penalty(points int, reason string) wafv1alpha1.Finding {
	return wafv1alpha1.Finding{Points: int32(-points), Reason: reason}
}

func dotted(s string) string  { return "." + strings.ToLower(s) + "/" }
func slashed(s string) string { return "/" + strings.ToLower(s) + "/" }
