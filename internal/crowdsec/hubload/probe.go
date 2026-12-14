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
	"encoding/base64"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	"sigs.k8s.io/yaml"
)

const headerContentType = "Content-Type"

// Probe is one HTTP request.
type Probe struct {
	Method         string
	Path           string
	Headers        [][2]string
	Body           []byte
	ClearUserAgent bool
}

func firstProbe(seclang string, rule wafv1alpha1.AppSecRule, raws []string) *Probe {
	for _, raw := range raws {
		p, err := parseRaw(raw)
		if err != nil {
			continue
		}
		if matches(seclang, p) {
			return &p
		}
	}
	for _, item := range rule.Rules {
		if p, ok := synthesize(item); ok && matches(seclang, p) {
			return &p
		}
	}
	return nil
}

func matches(seclang string, p Probe) bool {
	if p.Method == "" {
		p.Method = "GET"
	}
	if p.Path == "" {
		p.Path = "/"
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecRuleEngine On\nSecRequestBodyAccess On\n" + seclang + "\n"))
	if err != nil {
		return false
	}
	tx := waf.NewTransaction()
	defer func() { _ = tx.Close() }()
	tx.ProcessConnection("203.0.113.8", 41000, "127.0.0.1", 8080)
	tx.ProcessURI(p.Path, p.Method, "HTTP/1.1")
	tx.AddRequestHeader("Host", "www.example.com")
	if !p.ClearUserAgent {
		ua := header(p, "User-Agent")
		if ua == "" {
			ua = "kubewaf"
		}
		tx.AddRequestHeader("User-Agent", ua)
	}
	for _, h := range p.Headers {
		if strings.EqualFold(h[0], "Host") || strings.EqualFold(h[0], "User-Agent") {
			continue
		}
		tx.AddRequestHeader(h[0], h[1])
	}
	if len(p.Body) > 0 && header(p, "Content-Length") == "" {
		tx.AddRequestHeader("Content-Length", strconv.Itoa(len(p.Body)))
	}
	if it := tx.ProcessRequestHeaders(); it != nil {
		return true
	}
	if len(p.Body) > 0 {
		if it, _, err := tx.WriteRequestBody(p.Body); err != nil || it != nil {
			return it != nil
		}
	}
	it, err := tx.ProcessRequestBody()
	return err == nil && it != nil
}

func header(p Probe, name string) string {
	for _, h := range p.Headers {
		if strings.EqualFold(h[0], name) {
			return h[1]
		}
	}
	return ""
}

func indexTests() (map[string][]string, error) {
	owners := map[string][]string{}
	err := filepath.WalkDir(testsDir(), func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != "config.yaml" {
			return err
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var cfg struct {
			Rules []string `json:"appsec-rules"`
		}
		if err := yaml.Unmarshal(body, &cfg); err != nil {
			return nil
		}
		var files []string
		for _, rule := range cfg.Rules {
			files = append(files, fileBase(rule))
		}
		dir := filepath.Dir(path)
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		var raws []string
		for _, ent := range entries {
			if ent.IsDir() || ent.Name() == "config.yaml" || !strings.HasSuffix(ent.Name(), ".yaml") {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(dir, ent.Name()))
			if err != nil {
				return err
			}
			raws = append(raws, blockingRaws(raw)...)
		}
		for _, file := range files {
			owners[file] = append(owners[file], raws...)
		}
		return nil
	})
	return owners, err
}

func fileBase(ref string) string {
	ref = strings.TrimSpace(ref)
	if i := strings.LastIndex(ref, "/"); i >= 0 {
		ref = ref[i+1:]
	}
	if !strings.HasSuffix(ref, ".yaml") {
		ref += ".yaml"
	}
	return ref
}

func blockingRaws(body []byte) []string {
	var doc struct {
		HTTP []struct {
			Raw      []string `json:"raw"`
			Matchers []struct {
				Type   string   `json:"type"`
				Status []int    `json:"status"`
				DSL    []string `json:"dsl"`
			} `json:"matchers"`
		} `json:"http"`
	}
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return nil
	}
	var out []string
	for _, block := range doc.HTTP {
		allow := map[int]bool{}
		all := false
		for _, m := range block.Matchers {
			if m.Type == "status" {
				for _, code := range m.Status {
					if code == 403 {
						all = true
					}
				}
			}
			for _, expr := range m.DSL {
				if n, ok := dsl403(expr); ok {
					allow[n] = true
				}
			}
		}
		for i, raw := range block.Raw {
			if all || allow[i+1] {
				out = append(out, raw)
			}
		}
	}
	return out
}

var dslStatus = regexp.MustCompile(`status_code_(\d+)\s*==\s*403`)

func dsl403(expr string) (int, bool) {
	m := dslStatus.FindStringSubmatch(expr)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, false
	}
	return n, true
}

func parseRaw(raw string) (Probe, error) {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "{{Hostname}}", "www.example.com")
	raw = strings.ReplaceAll(raw, "{{BaseURL}}", "")
	raw = strings.ReplaceAll(raw, "{{RootURL}}", "")
	raw = strings.TrimLeft(raw, "\n")
	lines := strings.Split(raw, "\n")
	if len(lines) == 0 {
		return Probe{}, errSkip("empty request")
	}
	fields := strings.Fields(lines[0])
	if len(fields) < 2 {
		return Probe{}, errSkip("request line")
	}
	p := Probe{Method: fields[0], Path: fields[1]}
	if !strings.HasPrefix(p.Path, "/") {
		if u, err := url.Parse(p.Path); err == nil && u.Path != "" {
			p.Path = u.RequestURI()
		}
	}
	i := 1
	hasUA := false
	for ; i < len(lines); i++ {
		if lines[i] == "" {
			i++
			break
		}
		k, v, ok := strings.Cut(lines[i], ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if strings.EqualFold(k, "Host") {
			continue
		}
		if strings.EqualFold(k, "User-Agent") {
			hasUA = true
		}
		p.Headers = append(p.Headers, [2]string{k, v})
	}
	p.ClearUserAgent = !hasUA
	if i < len(lines) {
		p.Body = []byte(strings.TrimRight(strings.Join(lines[i:], "\n"), "\n"))
	}
	return p, nil
}

type skipErr string

func (e skipErr) Error() string { return string(e) }

func errSkip(msg string) error { return skipErr(msg) }

func synthesize(item wafv1alpha1.AppSecRuleItem) (Probe, bool) {
	if len(item.Or) > 0 && len(item.Zones) == 0 && len(item.And) == 0 {
		for _, child := range item.Or {
			if p, ok := synthesize(child); ok {
				return p, true
			}
		}
		return Probe{}, false
	}
	p := Probe{Method: "GET", Path: "/"}
	if len(item.Zones) > 0 {
		if !applyLeaf(&p, item) {
			return Probe{}, false
		}
	}
	for _, child := range item.And {
		q, ok := synthesize(child)
		if !ok || !mergeProbe(&p, q) {
			return Probe{}, false
		}
	}
	if len(item.Or) > 0 {
		ok := false
		for _, child := range item.Or {
			q, built := synthesize(child)
			if built && mergeProbe(&p, q) {
				ok = true
				break
			}
		}
		if !ok {
			return Probe{}, false
		}
	}
	if p.Method == "" {
		p.Method = "GET"
	}
	return p, true
}

func mergeProbe(dst *Probe, src Probe) bool {
	if src.Method != "" && src.Method != "GET" {
		if dst.Method != "" && dst.Method != "GET" && dst.Method != src.Method {
			return false
		}
		dst.Method = src.Method
	}
	if src.Path != "" && src.Path != "/" {
		if dst.Path == "" || dst.Path == "/" {
			dst.Path = src.Path
		} else if !strings.Contains(dst.Path, strings.TrimPrefix(src.Path, "/")) && !strings.Contains(src.Path, dst.Path) {
			dst.Path = strings.TrimRight(dst.Path, "/") + "/" + strings.TrimPrefix(src.Path, "/")
		}
	}
	dst.Headers = append(dst.Headers, src.Headers...)
	if len(src.Body) > 0 {
		if len(dst.Body) == 0 {
			dst.Body = src.Body
		} else {
			dst.Body = append(append(dst.Body, '&'), src.Body...)
		}
	}
	dst.ClearUserAgent = dst.ClearUserAgent || src.ClearUserAgent
	return true
}

func applyLeaf(p *Probe, item wafv1alpha1.AppSecRuleItem) bool {
	if item.Match == nil {
		return false
	}
	if hasCount(item.Transform) {
		return applyCount(p, item)
	}
	value := payload(item.Match.Value, item.Transform)
	switch item.Match.Type {
	case "libinjectionSQL":
		value = "1' OR '1'='1"
	case "libinjectionXSS":
		value = "<script>alert(1)</script>"
	case "regex":
		lit, ok := regexLiteral(item.Match.Value)
		if !ok {
			return false
		}
		value = lit
	}
	zone := ""
	if len(item.Zones) > 0 {
		zone = item.Zones[0]
	}
	switch zone {
	case "URI", "URI_FULL":
		p.Path = pathFor(item.Match.Type, value)
	case "METHOD":
		p.Method = value
		if item.Match.Type == "regex" {
			p.Method = "GET"
		}
	case "ARGS":
		key := "q"
		if len(item.Variables) > 0 {
			key = item.Variables[0]
		}
		p.Path = withQuery(p.Path, key, value)
	case "ARGS_NAMES":
		p.Path = withQuery(p.Path, value, "1")
	case "BODY_ARGS":
		key := "q"
		if len(item.Variables) > 0 {
			key = item.Variables[0]
		}
		p.Method = "POST"
		p.Body = []byte(url.QueryEscape(key) + "=" + url.QueryEscape(value))
		p.Headers = append(p.Headers, [2]string{headerContentType, "application/x-www-form-urlencoded"})
	case "BODY_ARGS_NAMES":
		p.Method = "POST"
		p.Body = []byte(url.QueryEscape(value) + "=1")
		p.Headers = append(p.Headers, [2]string{headerContentType, "application/x-www-form-urlencoded"})
	case "RAW_BODY":
		p.Method = "POST"
		p.Body = []byte(value)
		p.Headers = append(p.Headers, [2]string{headerContentType, "text/plain"})
	case "HEADERS":
		key := "X-Match"
		if len(item.Variables) > 0 {
			key = item.Variables[0]
		}
		p.Headers = append(p.Headers, [2]string{key, value})
	case "HEADERS_NAMES":
		p.Headers = append(p.Headers, [2]string{value, "1"})
	case "COOKIES":
		key := "c"
		if len(item.Variables) > 0 {
			key = item.Variables[0]
		}
		p.Headers = append(p.Headers, [2]string{"Cookie", key + "=" + value})
	case "FILENAMES", "FILES_NAMES":
		p.Method = "POST"
		boundary := "kubewaf"
		body := "--" + boundary + "\r\nContent-Disposition: form-data; name=\"f\"; filename=\"" + value + "\"\r\nContent-Type: text/plain\r\n\r\nx\r\n--" + boundary + "--\r\n"
		p.Body = []byte(body)
		p.Headers = append(p.Headers, [2]string{headerContentType, "multipart/form-data; boundary=" + boundary})
	default:
		return false
	}
	return true
}

func applyCount(p *Probe, item wafv1alpha1.AppSecRuleItem) bool {
	n := 1
	if item.Match.Value != "" {
		if v, err := strconv.Atoi(item.Match.Value); err == nil {
			n = v
		}
	}
	if item.Match.Type == "equals" && n == 0 {
		if len(item.Variables) > 0 && strings.EqualFold(item.Variables[0], "User-Agent") {
			p.ClearUserAgent = true
			return true
		}
		return false
	}
	if n < 1 {
		n = 1
	}
	key := "q"
	if len(item.Variables) > 0 {
		key = item.Variables[0]
	}
	var parts []string
	for i := 0; i < n; i++ {
		parts = append(parts, url.QueryEscape(key)+"="+strconv.Itoa(i+1))
	}
	joined := strings.Join(parts, "&")
	if len(item.Zones) == 0 {
		return false
	}
	switch item.Zones[0] {
	case "BODY_ARGS":
		p.Method = "POST"
		p.Body = []byte(joined)
		p.Headers = append(p.Headers, [2]string{headerContentType, "application/x-www-form-urlencoded"})
		return true
	case "ARGS":
		if strings.Contains(p.Path, "?") {
			p.Path += "&" + joined
		} else {
			p.Path += "?" + joined
		}
		return true
	default:
		return false
	}
}

func payload(value string, transforms []string) string {
	out := value
	for i := len(transforms) - 1; i >= 0; i-- {
		if transforms[i] == "b64decode" {
			out = base64.StdEncoding.EncodeToString([]byte(out))
		}
	}
	return out
}

func hasCount(transforms []string) bool {
	for _, t := range transforms {
		if t == "count" {
			return true
		}
	}
	return false
}

func pathFor(kind, value string) string {
	if value == "" {
		return "/kubewaf"
	}
	switch kind {
	case "equals":
		if strings.HasPrefix(value, "/") {
			return value
		}
		return "/" + value
	case "endsWith":
		if strings.HasPrefix(value, "/") {
			return value
		}
		return "/kubewaf/" + value
	case "startsWith":
		if strings.HasPrefix(value, "/") {
			return value + "x"
		}
		return "/" + value + "x"
	default:
		if strings.HasPrefix(value, "/") {
			return "/kubewaf" + value
		}
		return "/kubewaf/" + value
	}
}

func withQuery(path, key, value string) string {
	if path == "" {
		path = "/"
	}
	if key == "" {
		return path
	}
	q := url.Values{}
	q.Set(key, value)
	if strings.Contains(path, "?") {
		return path + "&" + q.Encode()
	}
	return path + "?" + q.Encode()
}

func regexLiteral(pattern string) (string, bool) {
	p := strings.TrimPrefix(pattern, "(?i)")
	if strings.ContainsAny(p, "()[]|+*?") && !strings.HasPrefix(pattern, "^GET") {
		return "", false
	}
	p = strings.Trim(p, "^$")
	p = strings.ReplaceAll(p, `\.`, ".")
	p = strings.ReplaceAll(p, `\-`, "-")
	if strings.Contains(p, `\`) {
		return "", false
	}
	if p == "" {
		return "", false
	}
	return p, true
}
