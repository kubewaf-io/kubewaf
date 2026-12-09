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

package resolve

import (
	"strings"
	"testing"

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	"github.com/kubewaf-io/kubewaf/internal/compile"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func TestSelectCRSPrecedence(t *testing.T) {
	local := crsHit("app", "immich-crs", "app", "immich", 4, int32ptr(10))
	remote := crsHit("sys", "baseline-crs", "sys", "baseline", 2, int32ptr(20))
	localOther := crsHit("app", "other-crs", "app", "other", 3, nil)
	remoteOther := crsHit("ops", "other-crs", "ops", "other", 3, nil)
	inline := &seclangv1alpha1.CRSSpec{Paranoia: 1}

	t.Run("remote only", func(t *testing.T) {
		got, err := SelectCRS("app", nil, []CRSHit{remote})
		if err != nil || got.Winner != "sys/baseline-crs" || got.Spec.Paranoia != 2 || len(got.Overridden) != 0 {
			t.Fatal(err, got)
		}
		if got.Spec.InboundAnomalyThreshold == nil || *got.Spec.InboundAnomalyThreshold != 20 {
			t.Fatal(got.Spec)
		}
	})
	t.Run("local beats remote", func(t *testing.T) {
		got, err := SelectCRS("app", nil, []CRSHit{remote, local})
		if err != nil || got.Winner != "app/immich-crs" || got.Spec.Paranoia != 4 {
			t.Fatal(err, got)
		}
		if got.Spec.InboundAnomalyThreshold == nil || *got.Spec.InboundAnomalyThreshold != 10 {
			t.Fatalf("winner spec was merged: %+v", got.Spec)
		}
		if len(got.Overridden) != 1 || got.Overridden[0].Object.Name != "baseline-crs" {
			t.Fatal(got.Overridden)
		}
	})
	t.Run("inline beats everything", func(t *testing.T) {
		got, err := SelectCRS("app", inline, []CRSHit{local, remote})
		if err != nil || got.Winner != "spec.crs" || got.Spec.Paranoia != 1 || got.Spec.InboundAnomalyThreshold != nil {
			t.Fatal(err, got.Spec)
		}
		if len(got.Overridden) != 2 {
			t.Fatal(got.Overridden)
		}
	})
	t.Run("local tie", func(t *testing.T) {
		_, err := SelectCRS("app", nil, []CRSHit{local, remote, localOther})
		if reason(err) != ReasonCRSConflict || !strings.Contains(err.Error(), "app/immich-crs") || !strings.Contains(err.Error(), "app/other-crs") {
			t.Fatal(err)
		}
	})
	t.Run("remote tie", func(t *testing.T) {
		_, err := SelectCRS("app", nil, []CRSHit{remote, remoteOther})
		if reason(err) != ReasonCRSConflict {
			t.Fatal(err)
		}
	})
}

func TestRenderedConfigKeepsOnlyTheWinner(t *testing.T) {
	detection := int32(4)
	local := crsHit("buttah-cloud-prod", "immich-crs", "buttah-cloud-prod", "immich", 4, int32ptr(10))
	local.Object.Spec.DetectionParanoia = &detection
	remote := crsHit("waf-system", "baseline-crs", "waf-system", "baseline", 2, int32ptr(20))
	choice, err := SelectCRS("buttah-cloud-prod", nil, []CRSHit{remote, local})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := compile.BuildProtection(compile.ProtectionInput{
		Namespace: "buttah-cloud-prod", Name: "immich",
		Spec: wafv1alpha1.ProtectionSpec{Mode: "Blocking", CRS: choice.Spec},
	})
	if err != nil {
		t.Fatal(err)
	}
	before := bundle.Before
	if !strings.Contains(before, "tx.blocking_paranoia_level=4") || !strings.Contains(before, "tx.detection_paranoia_level=4") {
		t.Fatalf("winner setvars missing\n%s", before)
	}
	if !strings.Contains(before, "tx.inbound_anomaly_score_threshold=10") {
		t.Fatalf("winner threshold missing\n%s", before)
	}
	if strings.Contains(before, "tx.blocking_paranoia_level=2") || strings.Contains(before, "tx.inbound_anomaly_score_threshold=20") {
		t.Fatalf("overridden setvars were emitted\n%s", before)
	}
}

func TestExpandRecordsTheRuleSetNamespace(t *testing.T) {
	baseline := &seclangv1alpha1.CRS{
		ObjectMeta: metav1.ObjectMeta{Name: "baseline-crs", Namespace: "waf-system"},
		Spec:       seclangv1alpha1.CRSSpec{Paranoia: 2, InboundAnomalyThreshold: int32ptr(20)},
	}
	immich := &seclangv1alpha1.CRS{
		ObjectMeta: metav1.ObjectMeta{Name: "immich-crs", Namespace: "waf-system"},
		Spec:       seclangv1alpha1.CRSSpec{Paranoia: 4, InboundAnomalyThreshold: int32ptr(10)},
	}
	baseSet := ruleSet("waf-system", "baseline", refNamed(seclangv1alpha1.KindCRS, "baseline-crs", ""))
	appSet := ruleSet("buttah-cloud-prod", "immich", refNamed(seclangv1alpha1.KindCRS, "immich-crs", "waf-system"))
	baseName := gatewayv1.ObjectName("baseline")
	crsName := gatewayv1.ObjectName("immich-crs")
	allowSet := &gatewayv1.ReferenceGrant{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-baseline", Namespace: "waf-system"},
		Spec: gatewayv1.ReferenceGrantSpec{
			From: []gatewayv1.ReferenceGrantFrom{{
				Group: "waf.kubewaf.io", Kind: "Protection", Namespace: "buttah-cloud-prod",
			}},
			To: []gatewayv1.ReferenceGrantTo{{
				Group: seclangv1alpha1.GroupName, Kind: seclangv1alpha1.KindRuleSet, Name: &baseName,
			}},
		},
	}
	allowCRS := &gatewayv1.ReferenceGrant{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-immich-crs", Namespace: "waf-system"},
		Spec: gatewayv1.ReferenceGrantSpec{
			From: []gatewayv1.ReferenceGrantFrom{{
				Group: seclangv1alpha1.GroupName, Kind: seclangv1alpha1.KindRuleSet, Namespace: "buttah-cloud-prod",
			}},
			To: []gatewayv1.ReferenceGrantTo{{
				Group: seclangv1alpha1.GroupName, Kind: seclangv1alpha1.KindCRS, Name: &crsName,
			}},
		},
	}
	exp, err := New(testClient(t, baseline, immich, baseSet, appSet, allowSet, allowCRS)).Expand(t.Context(), Referrer{
		Group: "waf.kubewaf.io", Kind: "Protection", Namespace: "buttah-cloud-prod", Name: "immich",
	}, []seclangv1alpha1.ObjectRef{
		refNamed(seclangv1alpha1.KindRuleSet, "baseline", "waf-system"),
		refNamed(seclangv1alpha1.KindRuleSet, "immich", ""),
	})
	if err != nil || len(exp.CRS) != 2 {
		t.Fatal(err, len(exp.CRS))
	}
	choice, err := SelectCRS("buttah-cloud-prod", nil, exp.CRS)
	if err != nil || choice.Winner != "waf-system/immich-crs" || choice.Spec.Paranoia != 4 {
		t.Fatal(err, choice)
	}
	if choice.Spec.InboundAnomalyThreshold == nil || *choice.Spec.InboundAnomalyThreshold != 10 {
		t.Fatalf("merged spec: %+v", choice.Spec)
	}
	if len(choice.Overridden) != 1 || choice.Overridden[0].Object.Name != "baseline-crs" || choice.Overridden[0].RuleSetNamespace != "waf-system" {
		t.Fatal(choice.Overridden)
	}
}

func crsHit(namespace, name, ruleSetNamespace, ruleSetName string, paranoia int32, inbound *int32) CRSHit {
	return CRSHit{
		Object: seclangv1alpha1.CRS{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
			Spec:       seclangv1alpha1.CRSSpec{Paranoia: paranoia, InboundAnomalyThreshold: inbound},
		},
		RuleSetNamespace: ruleSetNamespace,
		RuleSetName:      ruleSetName,
	}
}

func int32ptr(v int32) *int32 { return &v }
