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
	"strings"

	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
)

var (
	methodToken  = regexp.MustCompile(`^[A-Z][A-Z0-9_-]*$`)
	contentToken = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]{0,62}/[a-z0-9][a-z0-9.+-]{0,62}$`)
	charsetToken = regexp.MustCompile(`^[a-z0-9][a-z0-9._+-]*$`)
	versionToken = regexp.MustCompile(`^HTTP/[0-9]+(\.[0-9]+)?$`)
	extToken     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	headerToken  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`)
)

// ValidateCRSSpec rejects values that would change the shape of a setvar.
// OpenAPI patterns on the CRD are the same rules. Unset fields are the CRS default.
func ValidateCRSSpec(crs *wafv1alpha1.CRSSpec) error {
	if crs == nil {
		return nil
	}
	if err := validateTokens("allowedMethods", crs.AllowedMethods, 16, methodToken); err != nil {
		return err
	}
	if err := validateTokens("allowedRequestContentTypes", crs.AllowedRequestContentTypes, 16, contentToken); err != nil {
		return err
	}
	if err := validateTokens("allowedRequestContentTypeCharsets", crs.AllowedRequestContentTypeCharsets, 8, charsetToken); err != nil {
		return err
	}
	if err := validateTokens("allowedHTTPVersions", crs.AllowedHTTPVersions, 8, versionToken); err != nil {
		return err
	}
	if err := validateTokens("restrictedExtensions", crs.RestrictedExtensions, 128, extToken); err != nil {
		return err
	}
	if err := validateTokens("restrictedHeadersBasic", crs.RestrictedHeadersBasic, 32, headerToken); err != nil {
		return err
	}
	return validateTokens("restrictedHeadersExtended", crs.RestrictedHeadersExtended, 32, headerToken)
}

func validateTokens(field string, items []string, max int, re *regexp.Regexp) error {
	if len(items) > max {
		return fmt.Errorf("crs.%s has more than %d entries", field, max)
	}
	for _, item := range items {
		if strings.ContainsAny(item, "\"'\n\r,| ") || !re.MatchString(item) {
			return fmt.Errorf("crs.%s entry %q is not a single token", field, item)
		}
	}
	return nil
}

func crsSetvars(crs *wafv1alpha1.CRSSpec) ([]seclangv1alpha1.NonDisruptiveAction, error) {
	if err := ValidateCRSSpec(crs); err != nil {
		return nil, err
	}
	if crs == nil {
		return nil, nil
	}
	var sets []seclangv1alpha1.NonDisruptiveAction
	add := func(name, value string) {
		sets = append(sets, seclangv1alpha1.NonDisruptiveAction{
			Type: seclangv1alpha1.Setvar, Value: "tx." + name + "=" + value,
		})
	}
	addScores(&sets, crs.AnomalyScores)
	if crs.EarlyBlocking != nil {
		add("early_blocking", bit(*crs.EarlyBlocking))
	}
	if crs.SamplingPercentage != nil {
		add("sampling_percentage", fmt.Sprintf("%d", *crs.SamplingPercentage))
	}
	if crs.ReportingLevel != nil {
		add("reporting_level", fmt.Sprintf("%d", *crs.ReportingLevel))
	}
	if len(crs.AllowedMethods) > 0 {
		add("allowed_methods", strings.Join(crs.AllowedMethods, " "))
	}
	if len(crs.AllowedRequestContentTypes) > 0 {
		add("allowed_request_content_type", pipeList(crs.AllowedRequestContentTypes))
	}
	if len(crs.AllowedRequestContentTypeCharsets) > 0 {
		add("allowed_request_content_type_charset", pipeList(crs.AllowedRequestContentTypeCharsets))
	}
	if len(crs.AllowedHTTPVersions) > 0 {
		add("allowed_http_versions", strings.Join(crs.AllowedHTTPVersions, " "))
	}
	if len(crs.RestrictedExtensions) > 0 {
		add("restricted_extensions", dottedList(crs.RestrictedExtensions))
	}
	if len(crs.RestrictedHeadersBasic) > 0 {
		add("restricted_headers_basic", slashList(crs.RestrictedHeadersBasic))
	}
	if len(crs.RestrictedHeadersExtended) > 0 {
		add("restricted_headers_extended", slashList(crs.RestrictedHeadersExtended))
	}
	addArgLimits(&sets, crs.ArgLimits)
	addFileLimits(&sets, crs.FileLimits)
	if crs.ValidateUTF8Encoding != nil {
		add("crs_validate_utf8_encoding", bit(*crs.ValidateUTF8Encoding))
	}
	if crs.EnforceBodyprocURLEncoded != nil {
		add("enforce_bodyproc_urlencoded", bit(*crs.EnforceBodyprocURLEncoded))
	}
	if crs.AllowMethodOverrideParameter != nil {
		add("allow_method_override_parameter", bit(*crs.AllowMethodOverrideParameter))
	}
	if crs.EnableDefaultCollections != nil {
		add("enable_default_collections", bit(*crs.EnableDefaultCollections))
	}
	if crs.SkipResponseAnalysis != nil {
		add("crs_skip_response_analysis", bit(*crs.SkipResponseAnalysis))
	}
	return sets, nil
}

func addScores(sets *[]seclangv1alpha1.NonDisruptiveAction, scores *wafv1alpha1.AnomalyScores) {
	if scores == nil {
		return
	}
	addInt(sets, "critical_anomaly_score", scores.Critical)
	addInt(sets, "error_anomaly_score", scores.Error)
	addInt(sets, "warning_anomaly_score", scores.Warning)
	addInt(sets, "notice_anomaly_score", scores.Notice)
}

func addArgLimits(sets *[]seclangv1alpha1.NonDisruptiveAction, limits *wafv1alpha1.ArgLimits) {
	if limits == nil {
		return
	}
	addInt(sets, "max_num_args", limits.MaxNumArgs)
	addInt(sets, "arg_name_length", limits.ArgNameLength)
	addInt(sets, "arg_length", limits.ArgLength)
	addInt(sets, "total_arg_length", limits.TotalArgLength)
}

func addFileLimits(sets *[]seclangv1alpha1.NonDisruptiveAction, limits *wafv1alpha1.FileLimits) {
	if limits == nil {
		return
	}
	addInt(sets, "max_file_size", limits.MaxFileSize)
	addInt(sets, "combined_file_sizes", limits.CombinedFileSizes)
}

func addInt(sets *[]seclangv1alpha1.NonDisruptiveAction, name string, v *int32) {
	if v == nil {
		return
	}
	*sets = append(*sets, seclangv1alpha1.NonDisruptiveAction{
		Type: seclangv1alpha1.Setvar, Value: fmt.Sprintf("tx.%s=%d", name, *v),
	})
}

func bit(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

func pipeList(items []string) string {
	parts := make([]string, len(items))
	for i, item := range items {
		parts[i] = "|" + item + "|"
	}
	return strings.Join(parts, " ")
}

func dottedList(items []string) string {
	parts := make([]string, len(items))
	for i, item := range items {
		parts[i] = "." + item + "/"
	}
	return strings.Join(parts, " ")
}

func slashList(items []string) string {
	parts := make([]string, len(items))
	for i, item := range items {
		parts[i] = "/" + item + "/"
	}
	return strings.Join(parts, " ")
}
