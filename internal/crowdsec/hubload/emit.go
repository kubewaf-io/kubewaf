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

package hubload

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"

	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	"sigs.k8s.io/yaml"
)

const rulesetBatch = 60

// SkipFile lists collections that must not be applied, one "name reason" line.
func SkipFile(cases []Case) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# hub %s. Collections that fail admission or match a plain GET /.\n", HubCommit)
	for _, c := range cases {
		if c.Install {
			continue
		}
		fmt.Fprintf(&b, "%s %s\n", c.Collection.Name, c.Skip)
	}
	return b.String()
}

// Probes is TSV: file, method, path, header b64, body b64, clear-ua.
func Probes(cases []Case) string {
	var b strings.Builder
	for _, c := range cases {
		if c.Probe == nil || c.Skip != "" {
			continue
		}
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%s\t%t\n",
			c.File, c.Probe.Method, c.Probe.Path, encodeHeaders(c.Probe),
			base64.StdEncoding.EncodeToString(c.Probe.Body), c.Probe.ClearUserAgent)
	}
	return b.String()
}

func encodeHeaders(p *Probe) string {
	var b strings.Builder
	for _, h := range p.Headers {
		if strings.EqualFold(h[0], "Host") || strings.EqualFold(h[0], "User-Agent") {
			if strings.EqualFold(h[0], "User-Agent") {
				fmt.Fprintf(&b, "User-Agent: %s\n", h[1])
			}
			continue
		}
		fmt.Fprintf(&b, "%s: %s\n", h[0], h[1])
	}
	return base64.StdEncoding.EncodeToString([]byte(b.String()))
}

// AttachYAML is a RuleSet chain and a Blocking WAFPolicy for the installed collections.
func AttachYAML(cases []Case) ([]byte, error) {
	var names []string
	for _, c := range cases {
		if c.Install {
			names = append(names, c.Collection.Name)
		}
	}
	var sets []*wafv1alpha1.RuleSet
	var childNames []string
	for i := 0; i < len(names); i += rulesetBatch {
		j := i + rulesetBatch
		if j > len(names) {
			j = len(names)
		}
		name := fmt.Sprintf("crowdsec-hub-%d", i/rulesetBatch+1)
		childNames = append(childNames, name)
		refs := make([]wafv1alpha1.ObjectRef, 0, j-i)
		for _, n := range names[i:j] {
			refs = append(refs, ref(wafv1alpha1.KindCrowdSecCollection, n))
		}
		sets = append(sets, ruleSet(name, refs))
	}
	parent := "crowdsec-hub"
	if len(sets) == 1 {
		sets[0].Name = parent
	} else {
		refs := make([]wafv1alpha1.ObjectRef, 0, len(childNames))
		for _, n := range childNames {
			refs = append(refs, ref(wafv1alpha1.KindRuleSet, n))
		}
		sets = append([]*wafv1alpha1.RuleSet{ruleSet(parent, refs)}, sets...)
	}
	pol := &wafv1alpha1.WAFPolicy{
		TypeMeta:   metav1.TypeMeta{APIVersion: wafv1alpha1.GroupVersion.String(), Kind: "WAFPolicy"},
		ObjectMeta: metav1.ObjectMeta{Name: parent, Namespace: "default"},
		Spec: wafv1alpha1.WAFPolicySpec{
			TargetRefs: gatewayTargets(),
			Mode:       "Blocking",
			RuleSetRefs: []wafv1alpha1.ObjectRef{
				ref(wafv1alpha1.KindRuleSet, parent),
			},
		},
	}
	return marshalDocs(sets, pol)
}

func gatewayTargets() []gatewayv1.LocalPolicyTargetReference {
	group := gatewayv1.Group("gateway.networking.k8s.io")
	kind := gatewayv1.Kind("Gateway")
	return []gatewayv1.LocalPolicyTargetReference{{
		Group: group,
		Kind:  kind,
		Name:  "eg",
	}}
}

func ref(kind, name string) wafv1alpha1.ObjectRef {
	return wafv1alpha1.ObjectRef{Group: wafv1alpha1.GroupName, Kind: kind, Name: name}
}

func ruleSet(name string, refs []wafv1alpha1.ObjectRef) *wafv1alpha1.RuleSet {
	return &wafv1alpha1.RuleSet{
		TypeMeta:   metav1.TypeMeta{APIVersion: wafv1alpha1.GroupVersion.String(), Kind: "RuleSet"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec:       wafv1alpha1.RuleSetSpec{RuleRefs: refs},
	}
}

func marshalDocs(sets []*wafv1alpha1.RuleSet, pol *wafv1alpha1.WAFPolicy) ([]byte, error) {
	var buf bytes.Buffer
	for _, set := range sets {
		raw, err := yaml.Marshal(set)
		if err != nil {
			return nil, err
		}
		buf.Write(raw)
		if !bytes.HasSuffix(raw, []byte("\n")) {
			buf.WriteByte('\n')
		}
		buf.WriteString("---\n")
	}
	raw, err := yaml.Marshal(pol)
	if err != nil {
		return nil, err
	}
	buf.Write(raw)
	return buf.Bytes(), nil
}
