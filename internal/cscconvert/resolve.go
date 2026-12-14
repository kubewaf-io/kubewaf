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

package cscconvert

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	skipCRS = "duplicates the CRS baseline kubeWAF ships; pass --include-crs to convert it"
	batch   = 60
)

type hubFile struct {
	SourceURL string
	DestFile  string
	Type      string
}

type fileBody struct {
	dest  string
	kind  string
	body  string
	place seclangv1alpha1.Placement
}

// Source is one hub appsec rule after file resolution.
type Source struct {
	File          string
	Name          string
	DNS           string
	HasCollection bool
	// SecLang is the SecLang emitted from fetched files, not the collection translation.
	SecLang string
	// Skip is set when nothing from this file should be installed.
	Skip  string
	Notes []string
}

type fetchCache struct {
	client *http.Client
	body   map[string]string
}

func newFetchCache() *fetchCache {
	return &fetchCache{
		client: &http.Client{Timeout: 30 * time.Second},
		body:   map[string]string{},
	}
}

func crsBaseline(name string) bool {
	base := name
	if i := strings.LastIndex(name, "/"); i >= 0 {
		base = name[i+1:]
	}
	return base == "crs" || base == "crs-4.31"
}

func sideCar(raw map[string]any) ([]hubFile, []string) {
	var files []hubFile
	for _, item := range asSlice(raw["data"]) {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		files = append(files, hubFile{SourceURL: str(m["source_url"]), DestFile: str(m["dest_file"]), Type: str(m["type"])})
	}
	return files, strs(raw["seclang_files_rules"])
}

func (c *fetchCache) load(f hubFile, opt Options) (string, error) {
	if f.DestFile == "" {
		return "", fmt.Errorf("data entry has an empty dest_file")
	}
	if body, ok, err := readDataDir(opt.DataDir, f.DestFile); err != nil || ok {
		return body, err
	}
	if f.SourceURL == "" {
		return "", fmt.Errorf("data file %s is not in --data-dir and has no source_url", f.DestFile)
	}
	if body, ok := c.body[f.SourceURL]; ok {
		return body, nil
	}
	body, err := c.fetch(f.SourceURL)
	if err != nil {
		return "", fmt.Errorf("fetch %s: %w", f.SourceURL, err)
	}
	c.body[f.SourceURL] = body
	return body, nil
}

func readDataDir(dir, dest string) (string, bool, error) {
	if dir == "" {
		return "", false, nil
	}
	clean := path.Clean("/" + dest)
	rel := strings.TrimPrefix(clean, "/")
	if rel == "" || rel == "." || strings.HasPrefix(rel, "../") {
		return "", false, fmt.Errorf("dest_file %s escapes --data-dir", dest)
	}
	raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
	if os.IsNotExist(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return string(raw), true, nil
}

func (c *fetchCache) fetch(rawURL string) (string, error) {
	if !strings.HasPrefix(rawURL, "https://") {
		return "", fmt.Errorf("source_url must use https")
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "kubewaf-csc-convert")
	resp, err := c.client.Do(req)
	if err != nil {
		return "", err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	closeErr := resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %s", resp.Status)
	}
	if closeErr != nil {
		return "", closeErr
	}
	if err != nil {
		return "", err
	}
	return string(body), nil
}

func placeFor(dest string) seclangv1alpha1.Placement {
	if strings.Contains(dest, "-before") || strings.Contains(dest, "_before") {
		return seclangv1alpha1.PlacementBeforeCRS
	}
	return seclangv1alpha1.PlacementAfterCRS
}

func orderFor(place seclangv1alpha1.Placement) int32 {
	if place == seclangv1alpha1.PlacementBeforeCRS {
		return 100
	}
	return 1000
}

func matchGlob(pattern, name string) bool {
	pp := strings.Split(pattern, "/")
	nn := strings.Split(name, "/")
	if len(pp) != len(nn) {
		return false
	}
	for i := range pp {
		ok, err := path.Match(pp[i], nn[i])
		if err != nil || !ok {
			return false
		}
	}
	return true
}

func selected(files []fileBody, patterns []string) []fileBody {
	if len(patterns) == 0 {
		var out []fileBody
		for _, f := range files {
			if f.kind == "modsec" {
				out = append(out, f)
			}
		}
		return out
	}
	seen := map[string]struct{}{}
	var out []fileBody
	for _, pattern := range patterns {
		for _, f := range files {
			if _, ok := seen[f.dest]; ok {
				continue
			}
			if f.dest == pattern || matchGlob(pattern, f.dest) {
				seen[f.dest] = struct{}{}
				out = append(out, f)
			}
		}
	}
	for _, f := range files {
		if f.kind != "modsec" {
			continue
		}
		if _, ok := seen[f.dest]; ok {
			continue
		}
		seen[f.dest] = struct{}{}
		out = append(out, f)
	}
	return out
}

func inlineOperator(op *seclangv1alpha1.Operator, files map[string]string) error {
	token, ok := seclangv1alpha1.CanonicalOperator(op.Name)
	if !ok {
		return fmt.Errorf("unknown operator %s", op.Name)
	}
	if token != "pmFromFile" && token != "ipMatchFromFile" {
		return nil
	}
	body, ok := lookupBody(files, op.Value)
	if !ok {
		return fmt.Errorf("data file %s is not available to inline", op.Value)
	}
	lines := dataLines(body)
	if len(lines) == 0 {
		return fmt.Errorf("data file %s is empty", op.Value)
	}
	if token == "ipMatchFromFile" {
		joined := strings.Join(lines, " ")
		if len(joined) > 4096 {
			return fmt.Errorf("data file %s does not fit in @ipMatch", op.Value)
		}
		op.Name = seclangv1alpha1.IpMatch
		op.Value = joined
		return nil
	}
	spaced := false
	for _, line := range lines {
		if strings.ContainsAny(line, " \t") {
			spaced = true
			break
		}
	}
	if !spaced {
		joined := strings.Join(lines, " ")
		if len(joined) <= 4096 {
			op.Name = seclangv1alpha1.Pm
			op.Value = joined
			return nil
		}
	}
	alts := make([]string, len(lines))
	for i, line := range lines {
		alts[i] = regexp.QuoteMeta(line)
	}
	rx := "(?:" + strings.Join(alts, "|") + ")"
	if len(rx) > 4096 {
		return fmt.Errorf("data file %s does not fit in @pm or @rx", op.Value)
	}
	op.Name = seclangv1alpha1.Rx
	op.Value = rx
	return nil
}

func lookupBody(files map[string]string, name string) (string, bool) {
	if body, ok := files[name]; ok {
		return body, true
	}
	base := path.Base(name)
	for dest, body := range files {
		if path.Base(dest) == base {
			return body, true
		}
	}
	return "", false
}

func dataLines(body string) []string {
	var out []string
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}

func rewriteInline(lines []string, files map[string]string) ([]string, []string, error) {
	var out, notes []string
	for _, line := range lines {
		if !strings.Contains(line, "pmFromFile") && !strings.Contains(line, "ipMatchFromFile") && !strings.Contains(line, "@pmf") && !strings.Contains(line, "@ipMatchF") {
			out = append(out, line)
			continue
		}
		parsed, err := parseModSec(line, "seclang_rules", seclangv1alpha1.PlacementAfterCRS, 1000, files)
		if err != nil {
			return nil, nil, err
		}
		if parsed.text == "" {
			notes = append(notes, notesOr(parsed.notes, "seclang_rules line was not inlined"))
			continue
		}
		out = append(out, parsed.text)
		notes = append(notes, parsed.notes...)
	}
	return out, notes, nil
}

func notesOr(notes []string, fallback string) string {
	if len(notes) == 0 {
		return fallback
	}
	return notes[0]
}

func buildRuleSets(dns string, col *wafv1alpha1.CrowdSecCollection, rules []seclangv1alpha1.SecRule, actions []seclangv1alpha1.SecAction, opt Options) []wafv1alpha1.RuleSet {
	if len(rules) == 0 && len(actions) == 0 {
		return nil
	}
	var refs []wafv1alpha1.ObjectRef
	if col != nil {
		refs = append(refs, wafv1alpha1.ObjectRef{Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindCrowdSecCollection, Name: col.Name})
	}
	for i := range rules {
		refs = append(refs, wafv1alpha1.ObjectRef{Group: seclangv1alpha1.GroupName, Kind: seclangv1alpha1.KindSecRule, Name: rules[i].Name})
	}
	for i := range actions {
		refs = append(refs, wafv1alpha1.ObjectRef{Group: seclangv1alpha1.GroupName, Kind: seclangv1alpha1.KindSecAction, Name: actions[i].Name})
	}
	var sets []wafv1alpha1.RuleSet
	for i := 0; i < len(refs); i += batch {
		j := i + batch
		if j > len(refs) {
			j = len(refs)
		}
		name := dns + "-files"
		if len(refs) > batch || (col != nil && col.Name == name) {
			name = fmt.Sprintf("%s-files-%d", dns, i/batch+1)
		}
		sets = append(sets, wafv1alpha1.RuleSet{
			TypeMeta:   metav1.TypeMeta{APIVersion: wafv1alpha1.GroupVersion.String(), Kind: "RuleSet"},
			ObjectMeta: objectMeta(name, opt),
			Spec: wafv1alpha1.RuleSetSpec{
				AllowedNamespaces: opt.AllowedNamespaces,
				RuleRefs:          append([]wafv1alpha1.ObjectRef(nil), refs[i:j]...),
			},
		})
	}
	return sets
}

func objectMeta(name string, opt Options) metav1.ObjectMeta {
	meta := metav1.ObjectMeta{Name: name, Namespace: opt.Namespace, Labels: copyLabels(opt.Labels)}
	return meta
}

func copyLabels(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := map[string]string{}
	for k, v := range in {
		out[k] = v
	}
	return out
}

type piece struct {
	col     *wafv1alpha1.CrowdSecCollection
	rules   []seclangv1alpha1.SecRule
	actions []seclangv1alpha1.SecAction
	sets    []wafv1alpha1.RuleSet
	source  Source
}

func materializeRule(rule wafv1alpha1.AppSecRule, data []hubFile, patterns []string, origin string, opt Options, cache *fetchCache, seen map[string]int) (piece, error) {
	src := Source{File: fileBase(origin), Name: rule.Name, DNS: DNSName(rule.Name)}
	if crsBaseline(rule.Name) && !opt.IncludeCRS {
		src.Skip = skipCRS
		return piece{source: src}, nil
	}
	bodies, index, err := loadFiles(data, opt, cache)
	if err != nil {
		return piece{}, fmt.Errorf("%s: %w", rule.Name, err)
	}
	bodies, err = ensurePatterns(patterns, bodies, index, opt)
	if err != nil {
		return piece{}, fmt.Errorf("%s: %w", rule.Name, err)
	}
	lines, notes, err := rewriteInline(rule.SecLangRules, index)
	if err != nil {
		return piece{}, fmt.Errorf("%s: %w", rule.Name, err)
	}
	rule.SecLangRules = lines
	src.Notes = append(src.Notes, notes...)
	var rules []seclangv1alpha1.SecRule
	var actions []seclangv1alpha1.SecAction
	var texts []string
	for _, f := range selected(bodies, patterns) {
		parsed, err := parseModSec(f.body, f.dest, f.place, orderFor(f.place), index)
		if err != nil {
			return piece{}, fmt.Errorf("%s: %w", rule.Name, err)
		}
		src.Notes = append(src.Notes, parsed.notes...)
		for i := range parsed.rules {
			parsed.rules[i].TypeMeta = metav1.TypeMeta{APIVersion: seclangv1alpha1.GroupVersion.String(), Kind: seclangv1alpha1.KindSecRule}
			parsed.rules[i].Name = unique(nameWithID(src.DNS, parsed.rules[i].Spec.Metadata.ID), seen)
			parsed.rules[i].Namespace = opt.Namespace
			parsed.rules[i].Labels = traceLabels(opt.Labels, src.DNS)
		}
		for i := range parsed.actions {
			parsed.actions[i].TypeMeta = metav1.TypeMeta{APIVersion: seclangv1alpha1.GroupVersion.String(), Kind: seclangv1alpha1.KindSecAction}
			parsed.actions[i].Name = unique(nameWithID(src.DNS, parsed.actions[i].Spec.Metadata.ID), seen)
			parsed.actions[i].Namespace = opt.Namespace
			parsed.actions[i].Labels = traceLabels(opt.Labels, src.DNS)
		}
		rules = append(rules, parsed.rules...)
		actions = append(actions, parsed.actions...)
		if parsed.text != "" {
			texts = append(texts, parsed.text)
		}
	}
	src.SecLang = strings.Join(texts, "\n")
	hasInline := len(rule.Rules) > 0 || len(rule.SecLangRules) > 0
	var col *wafv1alpha1.CrowdSecCollection
	if hasInline {
		item := collectionFromRule(rule, opt)
		item.Name = unique(item.Name, seen)
		applyMeta(&item, opt)
		col = &item
		src.HasCollection = true
		src.DNS = item.Name
	}
	if !hasInline && len(rules) == 0 && len(actions) == 0 {
		src.Skip = notesOr(src.Notes, "data files produced no SecRule")
	}
	sets := buildRuleSets(src.DNS, col, rules, actions, opt)
	for i := range sets {
		sets[i].Name = unique(sets[i].Name, seen)
	}
	return piece{col: col, rules: rules, actions: actions, sets: sets, source: src}, nil
}

func loadFiles(data []hubFile, opt Options, cache *fetchCache) ([]fileBody, map[string]string, error) {
	var bodies []fileBody
	index := map[string]string{}
	for _, f := range data {
		body, err := cache.load(f, opt)
		if err != nil {
			return nil, nil, err
		}
		index[f.DestFile] = body
		bodies = append(bodies, fileBody{dest: f.DestFile, kind: f.Type, body: body, place: placeFor(f.DestFile)})
	}
	return bodies, index, nil
}

func ensurePatterns(patterns []string, bodies []fileBody, index map[string]string, opt Options) ([]fileBody, error) {
	have := map[string]struct{}{}
	for _, b := range bodies {
		have[b.dest] = struct{}{}
	}
	for _, pattern := range patterns {
		if strings.Contains(pattern, "*") {
			continue
		}
		if _, ok := have[pattern]; ok {
			continue
		}
		body, ok, err := readDataDir(opt.DataDir, pattern)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("seclang file %s is not in --data-dir and is not a data entry", pattern)
		}
		index[pattern] = body
		bodies = append(bodies, fileBody{dest: pattern, kind: "modsec", body: body, place: placeFor(pattern)})
	}
	return bodies, nil
}

func traceLabels(in map[string]string, dns string) map[string]string {
	out := copyLabels(in)
	if out == nil {
		out = map[string]string{}
	}
	out["kubewaf.io/crowdsec"] = dns
	return out
}

func fileBase(origin string) string {
	origin = strings.TrimSuffix(origin, filepath.Ext(origin))
	if i := strings.LastIndex(origin, "#"); i >= 0 {
		origin = origin[:i]
	}
	return filepath.Base(origin) + ".yaml"
}

func nameWithID(dns string, id int) string {
	suffix := fmt.Sprintf("-%d", id)
	base := dns
	if len(base)+len(suffix) > 63 {
		base = strings.Trim(base[:63-len(suffix)], "-")
	}
	return base + suffix
}
