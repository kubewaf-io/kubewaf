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
	"os"
	"path/filepath"
	"strings"

	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	"sigs.k8s.io/yaml"
)

// rulesetBatch stays under RuleSet's 64 refs and the resolver's 128-object walk.
// One WAFPolicy names one RuleSet, so the walk is the RuleSet plus these collections.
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

// Probes is TSV: policy, file, method, path, header b64, body b64, clear-ua.
func Probes(cases []Case) string {
	policy := policyFor(cases)
	var b strings.Builder
	for _, c := range cases {
		if c.Probe == nil || c.Skip != "" || c.Collection.Name == "" {
			continue
		}
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%s\t%s\t%t\n",
			policy[c.Collection.Name], c.File, c.Probe.Method, c.Probe.Path, encodeHeaders(c.Probe),
			base64.StdEncoding.EncodeToString(c.Probe.Body), c.Probe.ClearUserAgent)
	}
	return b.String()
}

func policyFor(cases []Case) map[string]string {
	var names []string
	for _, c := range cases {
		if c.Install && c.Collection.Name != "" && c.Probe != nil && c.Skip == "" {
			names = append(names, c.Collection.Name)
		}
	}
	out := map[string]string{}
	for i, name := range names {
		out[name] = fmt.Sprintf("crowdsec-hub-%d", i/rulesetBatch+1)
	}
	return out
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

// AttachYAML is one RuleSet and one Blocking WAFPolicy per batch.
// A single policy cannot expand more than 128 objects, so the batches are not nested.
func AttachYAML(cases []Case) ([]byte, error) {
	var names []string
	for _, c := range cases {
		if c.Install && c.Collection.Name != "" && c.Probe != nil && c.Skip == "" {
			names = append(names, c.Collection.Name)
		}
	}
	var sets []*wafv1alpha1.RuleSet
	var pols []*wafv1alpha1.WAFPolicy
	for i := 0; i < len(names); i += rulesetBatch {
		j := i + rulesetBatch
		if j > len(names) {
			j = len(names)
		}
		name := fmt.Sprintf("crowdsec-hub-%d", i/rulesetBatch+1)
		refs := make([]wafv1alpha1.ObjectRef, 0, j-i)
		for _, n := range names[i:j] {
			refs = append(refs, ref(wafv1alpha1.KindCrowdSecCollection, n))
		}
		sets = append(sets, ruleSet(name, refs))
		pols = append(pols, &wafv1alpha1.WAFPolicy{
			TypeMeta:   metav1.TypeMeta{APIVersion: wafv1alpha1.GroupVersion.String(), Kind: "WAFPolicy"},
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: wafv1alpha1.WAFPolicySpec{
				TargetRefs: gatewayTargets(),
				Mode:       "Blocking",
				RuleSetRefs: []wafv1alpha1.ObjectRef{
					ref(wafv1alpha1.KindRuleSet, name),
				},
			},
		})
	}
	return marshalDocs(sets, pols)
}

// WritePolicyFiles writes one RuleSet plus its WAFPolicy per batch.
func WritePolicyFiles(dir string, cases []Case) error {
	raw, err := AttachYAML(cases)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	docs := strings.Split(string(raw), "---\n")
	// Each batch is a RuleSet document followed by its WAFPolicy document.
	for i := 0; i+1 < len(docs); i += 2 {
		set := strings.TrimSpace(docs[i])
		pol := strings.TrimSpace(docs[i+1])
		if set == "" || pol == "" {
			continue
		}
		name := fmt.Sprintf("crowdsec-hub-%d", i/2+1)
		body := set + "\n---\n" + pol + "\n"
		if err := os.WriteFile(filepath.Join(dir, name+".yaml"), []byte(body), 0o644); err != nil {
			return err
		}
	}
	return nil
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

func marshalDocs(sets []*wafv1alpha1.RuleSet, pols []*wafv1alpha1.WAFPolicy) ([]byte, error) {
	var buf bytes.Buffer
	write := func(obj any) error {
		raw, err := yaml.Marshal(obj)
		if err != nil {
			return err
		}
		buf.Write(raw)
		if !bytes.HasSuffix(raw, []byte("\n")) {
			buf.WriteByte('\n')
		}
		buf.WriteString("---\n")
		return nil
	}
	for i := range sets {
		if err := write(sets[i]); err != nil {
			return nil, err
		}
		if err := write(pols[i]); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}
