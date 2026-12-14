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

// Package cscconvert turns CrowdSec hub YAML into CrowdSecCollection manifests.
package cscconvert

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	goyaml "go.yaml.in/yaml/v3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

const perCollection = 64

// Options are the CLI knobs that affect every object.
type Options struct {
	Namespace         string
	Name              string
	Labels            map[string]string
	AllowedNamespaces wafv1alpha1.AllowedNamespaces
}

// Convert reads CrowdSec YAML from files, directories, or stdin ("-") and
// returns manifests in DNS-name order. A directory is walked for .yaml/.yml.
// AppSec rule files become one collection each. A collection file keeps its
// hub fields and inlines appsec-rules documents loaded in the same run.
func Convert(paths []string, opt Options) ([]wafv1alpha1.CrowdSecCollection, error) {
	docs, err := readAll(paths)
	if err != nil {
		return nil, err
	}
	rules := map[string]wafv1alpha1.AppSecRule{}
	var colDocs []doc
	for _, doc := range docs {
		switch classify(doc.raw) {
		case kindRule:
			rule, err := decodeRule(doc.raw)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", doc.origin, err)
			}
			if rule.Name == "" {
				return nil, fmt.Errorf("%s: appsec rule name is empty", doc.origin)
			}
			rules[rule.Name] = rule
		case kindCollection:
			colDocs = append(colDocs, doc)
		default:
			return nil, fmt.Errorf("%s: not a CrowdSec collection or appsec rule", doc.origin)
		}
	}
	var cols []wafv1alpha1.CrowdSecCollection
	names := make([]string, 0, len(rules))
	for name := range rules {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		cols = append(cols, collectionFromRule(rules[name], opt))
	}
	for _, doc := range colDocs {
		col, err := collectionFromHub(doc.raw, rules)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", doc.origin, err)
		}
		cols = append(cols, col...)
	}
	if opt.Name != "" {
		if len(cols) != 1 {
			return nil, fmt.Errorf("--name applies to a single object, got %d", len(cols))
		}
		cols[0].Name = DNSName(opt.Name)
	}
	seen := map[string]int{}
	for i := range cols {
		base := cols[i].Name
		if base == "" {
			base = DNSName(cols[i].Spec.Name)
		}
		cols[i].Name = unique(base, seen)
		applyMeta(&cols[i], opt)
	}
	sort.Slice(cols, func(i, j int) bool {
		if cols[i].Name == cols[j].Name {
			return cols[i].Spec.Name < cols[j].Spec.Name
		}
		return cols[i].Name < cols[j].Name
	})
	return cols, nil
}

// Marshal writes objects as YAML documents separated by ---.
func Marshal(cols []wafv1alpha1.CrowdSecCollection) ([]byte, error) {
	var buf bytes.Buffer
	for i := range cols {
		raw, err := marshalOne(cols[i])
		if err != nil {
			return nil, err
		}
		if i > 0 {
			buf.WriteString("---\n")
		}
		buf.Write(raw)
	}
	return buf.Bytes(), nil
}

func marshalOne(col wafv1alpha1.CrowdSecCollection) ([]byte, error) {
	raw, err := json.Marshal(col)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	delete(doc, "status")
	out, err := yaml.Marshal(doc)
	if err != nil {
		return nil, err
	}
	if !bytes.HasSuffix(out, []byte("\n")) {
		out = append(out, '\n')
	}
	return out, nil
}

// WriteDir writes one <metadata.name>.yaml per object.
func WriteDir(dir string, cols []wafv1alpha1.CrowdSecCollection) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	keep := map[string]struct{}{}
	for i := range cols {
		raw, err := marshalOne(cols[i])
		if err != nil {
			return err
		}
		name := cols[i].Name + ".yaml"
		keep[name] = struct{}{}
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o644); err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, ent := range entries {
		if !strings.HasSuffix(ent.Name(), ".yaml") {
			continue
		}
		if _, ok := keep[ent.Name()]; ok {
			continue
		}
		if err := os.Remove(filepath.Join(dir, ent.Name())); err != nil {
			return err
		}
	}
	return nil
}

// DNSName makes a CrowdSec name into a DNS-1123 label.
func DNSName(name string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(name) {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if ok {
			b.WriteRune(r)
			prevDash = false
			continue
		}
		if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		s = "crowdsec"
	}
	if len(s) > 63 {
		s = strings.Trim(s[:63], "-")
	}
	return s
}

func unique(base string, seen map[string]int) string {
	n := seen[base]
	seen[base] = n + 1
	if n == 0 {
		return base
	}
	suffix := "-" + strconv.Itoa(n+1)
	trim := base
	if len(trim)+len(suffix) > 63 {
		trim = strings.Trim(trim[:63-len(suffix)], "-")
	}
	return trim + suffix
}

func applyMeta(col *wafv1alpha1.CrowdSecCollection, opt Options) {
	col.TypeMeta = metav1.TypeMeta{APIVersion: wafv1alpha1.GroupVersion.String(), Kind: "CrowdSecCollection"}
	col.Namespace = opt.Namespace
	if len(opt.Labels) > 0 {
		if col.Labels == nil {
			col.Labels = map[string]string{}
		}
		for k, v := range opt.Labels {
			col.Labels[k] = v
		}
	}
	if opt.AllowedNamespaces.From != "" {
		col.Spec.AllowedNamespaces = opt.AllowedNamespaces
	}
}

func collectionFromRule(rule wafv1alpha1.AppSecRule, opt Options) wafv1alpha1.CrowdSecCollection {
	return wafv1alpha1.CrowdSecCollection{
		ObjectMeta: metav1.ObjectMeta{Name: DNSName(rule.Name)},
		Spec: wafv1alpha1.CrowdSecCollectionSpec{
			Name:              rule.Name,
			Description:       rule.Description,
			AppsecRules:       []wafv1alpha1.AppSecRule{rule},
			AllowedNamespaces: opt.AllowedNamespaces,
		},
	}
}

func collectionFromHub(raw map[string]any, rules map[string]wafv1alpha1.AppSecRule) ([]wafv1alpha1.CrowdSecCollection, error) {
	name, _ := raw["name"].(string)
	if name == "" {
		return nil, fmt.Errorf("collection name is empty")
	}
	var inlined []wafv1alpha1.AppSecRule
	for _, item := range asSlice(raw["appsec-rules"]) {
		switch v := item.(type) {
		case string:
			if rule, ok := rules[v]; ok {
				inlined = append(inlined, rule)
			}
		case map[string]any:
			rule, err := decodeRule(v)
			if err != nil {
				return nil, err
			}
			inlined = append(inlined, rule)
		}
	}
	base := wafv1alpha1.CrowdSecCollectionSpec{
		Name:          name,
		Description:   str(raw["description"]),
		Author:        str(raw["author"]),
		Tags:          strs(raw["tags"]),
		Parsers:       strs(raw["parsers"]),
		Scenarios:     strs(raw["scenarios"]),
		Postoverflows: strs(raw["postoverflows"]),
		Collections:   strs(raw["collections"]),
		Contexts:      strs(raw["contexts"]),
		AppsecConfigs: strs(raw["appsec-configs"]),
		Labels:        strMap(raw["labels"]),
	}
	if len(inlined) == 0 {
		col := wafv1alpha1.CrowdSecCollection{ObjectMeta: metav1.ObjectMeta{Name: DNSName(name)}, Spec: base}
		return []wafv1alpha1.CrowdSecCollection{col}, nil
	}
	var out []wafv1alpha1.CrowdSecCollection
	for i := 0; i < len(inlined); i += perCollection {
		j := i + perCollection
		if j > len(inlined) {
			j = len(inlined)
		}
		spec := base
		spec.AppsecRules = append([]wafv1alpha1.AppSecRule(nil), inlined[i:j]...)
		n := DNSName(name)
		if len(inlined) > perCollection {
			n = unique(n, map[string]int{n: i / perCollection})
		}
		out = append(out, wafv1alpha1.CrowdSecCollection{ObjectMeta: metav1.ObjectMeta{Name: n}, Spec: spec})
	}
	return out, nil
}

const (
	kindRule       = "rule"
	kindCollection = "collection"
)

func classify(raw map[string]any) string {
	if items := asSlice(raw["rules"]); len(items) > 0 {
		if _, ok := items[0].(map[string]any); ok {
			return kindRule
		}
	}
	if _, ok := raw["seclang_rules"]; ok {
		return kindRule
	}
	if _, ok := raw["seclang_files_rules"]; ok {
		return kindRule
	}
	if _, ok := raw["data"]; ok {
		if _, parsers := raw["parsers"]; !parsers {
			return kindRule
		}
	}
	if raw["name"] != nil && (raw["parsers"] != nil || raw["scenarios"] != nil || raw["appsec-rules"] != nil || raw["appsec-configs"] != nil || raw["collections"] != nil || raw["postoverflows"] != nil || raw["contexts"] != nil) {
		return kindCollection
	}
	return ""
}

func decodeRule(raw map[string]any) (wafv1alpha1.AppSecRule, error) {
	norm := normalize(raw)
	body, err := json.Marshal(norm)
	if err != nil {
		return wafv1alpha1.AppSecRule{}, err
	}
	var rule wafv1alpha1.AppSecRule
	if err := json.Unmarshal(body, &rule); err != nil {
		return wafv1alpha1.AppSecRule{}, err
	}
	return rule, nil
}

func normalize(v any) any {
	switch t := v.(type) {
	case map[string]any:
		if m, ok := t["match"].(map[string]any); ok {
			m["value"] = stringify(m["value"])
		}
		if labels, ok := t["labels"].(map[string]any); ok {
			if ref, ok := labels["references"].(string); ok {
				labels["references"] = []any{ref}
			}
		}
		for k, child := range t {
			t[k] = normalize(child)
		}
		return t
	case []any:
		for i := range t {
			t[i] = normalize(t[i])
		}
		return t
	default:
		return v
	}
}

func stringify(v any) any {
	switch n := v.(type) {
	case float64:
		return strconv.FormatFloat(n, 'f', -1, 64)
	case int:
		return strconv.Itoa(n)
	case json.Number:
		return n.String()
	case bool:
		if n {
			return "true"
		}
		return "false"
	default:
		return v
	}
}

type doc struct {
	origin string
	raw    map[string]any
}

func readAll(paths []string) ([]doc, error) {
	if len(paths) == 0 {
		return readReader("-", os.Stdin)
	}
	var out []doc
	var files []string
	for _, path := range paths {
		if path == "-" {
			docs, err := readReader("-", os.Stdin)
			if err != nil {
				return nil, err
			}
			out = append(out, docs...)
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			files = append(files, path)
			continue
		}
		err = filepath.WalkDir(path, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			if strings.HasSuffix(strings.ToLower(d.Name()), ".yaml") || strings.HasSuffix(strings.ToLower(d.Name()), ".yml") {
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(files)
	for _, path := range files {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		docs, err := readReader(path, f)
		_ = f.Close()
		if err != nil {
			return nil, err
		}
		out = append(out, docs...)
	}
	return out, nil
}

func readReader(origin string, r io.Reader) ([]doc, error) {
	body, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	dec := goyaml.NewDecoder(bytes.NewReader(body))
	var out []doc
	for i := 0; ; i++ {
		var raw map[string]any
		err := dec.Decode(&raw)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", origin, err)
		}
		if len(raw) == 0 {
			continue
		}
		out = append(out, doc{origin: fmt.Sprintf("%s#%d", origin, i), raw: raw})
	}
	return out, nil
}

func asSlice(v any) []any {
	s, _ := v.([]any)
	return s
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func strs(v any) []string {
	var out []string
	for _, item := range asSlice(v) {
		if s, ok := item.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func strMap(v any) map[string]string {
	m, ok := v.(map[string]any)
	if !ok || len(m) == 0 {
		return nil
	}
	out := map[string]string{}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out[k] = fmt.Sprint(m[k])
	}
	return out
}
