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
	"strings"
	"testing"

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
)

func TestCRSSetvars(t *testing.T) {
	critical, sampling, early := int32(7), int32(80), true
	utf8, skip := false, true
	maxArgs, fileSize := int32(300), int32(2048)
	bundle, err := BuildProtection(ProtectionInput{
		Namespace: "app", Name: "edge",
		Spec: wafv1alpha1.ProtectionSpec{CRS: &seclangv1alpha1.CRSSpec{
			Paranoia:                          2,
			AnomalyScores:                     &seclangv1alpha1.AnomalyScores{Critical: &critical},
			EarlyBlocking:                     &early,
			SamplingPercentage:                &sampling,
			AllowedMethods:                    []string{"GET", "POST", "PUT"},
			AllowedRequestContentTypes:        []string{"application/json", "text/plain"},
			AllowedRequestContentTypeCharsets: []string{"utf-8"},
			AllowedHTTPVersions:               []string{"HTTP/1.1", "HTTP/2"},
			RestrictedExtensions:              []string{"bak", "sql"},
			RestrictedHeadersBasic:            []string{"proxy", "expect"},
			RestrictedHeadersExtended:         []string{"accept-charset"},
			ArgLimits:                         &seclangv1alpha1.ArgLimits{MaxNumArgs: &maxArgs},
			FileLimits:                        &seclangv1alpha1.FileLimits{MaxFileSize: &fileSize},
			ValidateUTF8Encoding:              &utf8,
			EnforceBodyprocURLEncoded:         &early,
			AllowMethodOverrideParameter:      &early,
			EnableDefaultCollections:          &early,
			SkipResponseAnalysis:              &skip,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	before := bundle.Before
	want := []string{
		"tx.blocking_paranoia_level=2",
		"tx.critical_anomaly_score=7",
		"tx.early_blocking=1",
		"tx.sampling_percentage=80",
		"tx.allowed_methods=GET POST PUT",
		"tx.allowed_request_content_type=|application/json| |text/plain|",
		"tx.allowed_request_content_type_charset=|utf-8|",
		"tx.allowed_http_versions=HTTP/1.1 HTTP/2",
		"tx.restricted_extensions=.bak/ .sql/",
		"tx.restricted_headers_basic=/proxy/ /expect/",
		"tx.restricted_headers_extended=/accept-charset/",
		"tx.max_num_args=300",
		"tx.max_file_size=2048",
		"tx.crs_validate_utf8_encoding=0",
		"tx.enforce_bodyproc_urlencoded=1",
		"tx.allow_method_override_parameter=1",
		"tx.enable_default_collections=1",
		"tx.crs_skip_response_analysis=1",
	}
	for _, line := range want {
		if !strings.Contains(before, "setvar:"+line) && !strings.Contains(before, line) {
			t.Fatalf("missing %s\n%s", line, before)
		}
	}
	if strings.Contains(before, "tx.error_anomaly_score") || strings.Contains(before, "tx.reporting_level") {
		t.Fatalf("unset field was emitted\n%s", before)
	}
}

func TestCRSInjectionRejected(t *testing.T) {
	bad := []seclangv1alpha1.CRSSpec{
		{AllowedMethods: []string{"GET,POST"}},
		{AllowedMethods: []string{"GET\nDELETE"}},
		{AllowedMethods: []string{"get"}},
		{AllowedRequestContentTypes: []string{"application/json'"}},
		{RestrictedExtensions: []string{".bak"}},
		{RestrictedHeadersBasic: []string{"/proxy/"}},
		{AllowedHTTPVersions: []string{"HTTP/1.1,HTTP/2"}},
	}
	for _, spec := range bad {
		if err := ValidateCRSSpec(&spec); err == nil {
			t.Fatalf("accepted %+v", spec)
		}
		if _, err := BuildProtection(ProtectionInput{
			Namespace: "app", Name: "edge",
			Spec: wafv1alpha1.ProtectionSpec{CRS: &spec},
		}); err == nil {
			t.Fatalf("compiled %+v", spec)
		}
	}
}
