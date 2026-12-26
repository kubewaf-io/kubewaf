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

package crowdsec

import (
	"strings"
	"testing"

	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	"github.com/kubewaf-io/kubewaf/internal/compile"
)

func TestTranslatePHPUnitRule(t *testing.T) {
	confidence := int32(3)
	spoofable := int32(0)
	spec := wafv1alpha1.CrowdSecCollectionSpec{
		Name: "crowdsecurity/appsec-virtual-patching",
		AppsecRules: []wafv1alpha1.AppSecRule{{
			Name:        "crowdsecurity/vpatch-CVE-2017-9841",
			Description: "PHPUnit RCE (CVE-2017-9841)",
			Labels: &wafv1alpha1.AppSecLabels{
				Type:           "exploit",
				Service:        "http",
				Confidence:     &confidence,
				Spoofable:      &spoofable,
				Behavior:       "http:exploit",
				Label:          "PHPUnit - RCE",
				Classification: []string{"cve.CVE-2017-9841"},
			},
			Rules: []wafv1alpha1.AppSecRuleItem{{
				And: []wafv1alpha1.AppSecRuleItem{{
					Zones:     []string{"URI"},
					Transform: []string{"lowercase"},
					Match:     &wafv1alpha1.AppSecMatch{Type: "endsWith", Value: "/util/php/eval-stdin.php"},
				}},
			}},
		}},
	}
	text, ids, err := Translate(spec)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) == 0 || !strings.Contains(text, "SecRule") || !strings.Contains(text, "REQUEST_FILENAME") {
		t.Fatalf("text %q ids %v", text, ids)
	}
	if strings.Contains(text, "id:980100") || strings.Contains(text, "id:980091") {
		t.Fatalf("reserved id in %s", text)
	}
	for _, id := range ids {
		if reserved(id) {
			t.Fatalf("reserved id %d", id)
		}
	}
	if err := compile.Parse(text); err != nil {
		t.Fatal(err)
	}
}

func TestTranslateRejectsReservedID(t *testing.T) {
	_, _, err := Translate(wafv1alpha1.CrowdSecCollectionSpec{
		AppsecRules: []wafv1alpha1.AppSecRule{{
			Name:         "local/native",
			SecLangRules: []string{`SecRule ARGS "@rx x" "id:980100,phase:1,pass,nolog"`},
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatal(err)
	}
	_, _, err = Translate(wafv1alpha1.CrowdSecCollectionSpec{
		AppsecRules: []wafv1alpha1.AppSecRule{{
			Name:         "local/native",
			SecLangRules: []string{`SecRule ARGS "@rx x" "id:988000,phase:1,pass,nolog"`},
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatal(err)
	}
}

func TestEmptyCollectionTranslates(t *testing.T) {
	text, ids, err := Translate(wafv1alpha1.CrowdSecCollectionSpec{Name: "crowdsecurity/empty"})
	if err != nil || text != "" || len(ids) != 0 {
		t.Fatalf("%q %v %v", text, ids, err)
	}
}
