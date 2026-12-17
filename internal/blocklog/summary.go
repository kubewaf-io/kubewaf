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

// Package blocklog parses the one JSON object kubeWAF logs for a blocked or
// detected request. Schema v1 is the original field set. Schema v2 adds the
// per-paranoia scores and a url-encoded match list. Parse accepts both.
package blocklog

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// SchemaV1 is the original line. A missing schema field is v1.
const SchemaV1 = "v1"

// SchemaV2 adds scores, families, and the matches list.
const SchemaV2 = "v2"

// withVariables is implemented by Coraza's transaction. The public Transaction
// interface does not expose the collections.
type withVariables interface {
	Variables() plugintypes.TransactionVariables
}

// Summary is the block log. Request fields are strings so the SecLang macro
// line and this encoder use one schema.
type Summary struct {
	Schema           string          `json:"schema,omitempty"`
	Event            string          `json:"event"`
	Action           string          `json:"action"`
	Policy           string          `json:"policy"`
	PolicyKind       string          `json:"policy_kind"`
	Route            string          `json:"route"`
	Host             string          `json:"host"`
	Method           string          `json:"method"`
	Path             string          `json:"path"`
	ClientIP         string          `json:"client_ip"`
	Score            string          `json:"score"`
	Threshold        string          `json:"threshold"`
	Paranoia         string          `json:"paranoia"`
	RequestID        string          `json:"request_id"`
	Scores           *AnomalyScores  `json:"scores,omitempty"`
	Families         *AttackFamilies `json:"families,omitempty"`
	Matches          string          `json:"matches,omitempty"`
	MatchesTruncated string          `json:"matches_truncated,omitempty"`
	Rules            []RuleHit       `json:"rules,omitempty"`
}

// AnomalyScores are the CRS 4 inbound counters tx.inbound_anomaly_score_pl1
// through pl4. They are strings because the SecLang line expands macros.
type AnomalyScores struct {
	PL1 string `json:"pl1"`
	PL2 string `json:"pl2"`
	PL3 string `json:"pl3"`
	PL4 string `json:"pl4"`
}

// AttackFamilies are the CRS category counters. Protocol rules often increment
// only the paranoia counter, so a protocol hit can leave these at 0.
type AttackFamilies struct {
	SQLi     string `json:"sqli"`
	XSS      string `json:"xss"`
	RFI      string `json:"rfi"`
	LFI      string `json:"lfi"`
	RCE      string `json:"rce"`
	PHP      string `json:"php"`
	Protocol string `json:"protocol"`
	Session  string `json:"session"`
}

// RuleHit is one matched rule, not the final deny rule alone.
// Variable is the Coraza target, for example REQUEST_COOKIES:Session-A or
// REQUEST_HEADERS::path. Value is set only when the policy opted in.
type RuleHit struct {
	ID         string `json:"id"`
	Msg        string `json:"msg,omitempty"`
	Variable   string `json:"variable,omitempty"`
	Severity   string `json:"severity,omitempty"`
	Paranoia   string `json:"paranoia,omitempty"`
	Value      string `json:"value,omitempty"`
	Disruptive bool   `json:"disruptive,omitempty"`
}

// Meta is the policy identity baked into the line. Request fields come from the transaction.
type Meta struct {
	Action     string
	Policy     string
	PolicyKind string
	Route      string
	// MatchedValues copies the matched bytes onto each rule. Leave it false.
	MatchedValues bool
}

// unmarshalLogLine parses one summary part. Coraza v3.8.2 unescapes \" in an
// action value, so the error callback receives JSON. Coraza v3.8.1 stores the
// backslashes. Composer 0.13.0 embeds v3.8.1, so the same directive logs \"
// until that image is rebuilt. A line that is not JSON is parsed again with
// those escapes removed.
func unmarshalLogLine(line string, dest any) error {
	if err := json.Unmarshal([]byte(line), dest); err == nil {
		return nil
	} else if !strings.Contains(line, `\"`) {
		return err
	}
	return json.Unmarshal([]byte(strings.ReplaceAll(line, `\"`, `"`)), dest)
}

// Join merges the JSON parts of one block. Coraza's error log keeps 280 bytes
// of msg, so the phase-5 rules log several objects that share a part number.
// A single complete line is accepted too.
func Join(lines []string) (Summary, error) {
	type row struct {
		Summary
		Part int `json:"part"`
	}
	rows := make([]row, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var item row
		if err := unmarshalLogLine(line, &item); err != nil {
			return Summary{}, err
		}
		rows = append(rows, item)
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Part < rows[j].Part })
	var sum Summary
	var matches, host, method, path, ip, req, route, policy strings.Builder
	for _, item := range rows {
		if item.Schema != "" {
			sum.Schema = item.Schema
		}
		if item.Event != "" {
			sum.Event = item.Event
		}
		if item.Action != "" {
			sum.Action = item.Action
		}
		if item.PolicyKind != "" {
			sum.PolicyKind = item.PolicyKind
		}
		if item.Score != "" {
			sum.Score = item.Score
		}
		if item.Threshold != "" {
			sum.Threshold = item.Threshold
		}
		if item.Paranoia != "" {
			sum.Paranoia = item.Paranoia
		}
		if item.MatchesTruncated != "" {
			sum.MatchesTruncated = item.MatchesTruncated
		}
		if item.Scores != nil {
			sum.Scores = item.Scores
		}
		if item.Families != nil {
			sum.Families = item.Families
		}
		policy.WriteString(item.Policy)
		route.WriteString(item.Route)
		host.WriteString(item.Host)
		method.WriteString(item.Method)
		path.WriteString(item.Path)
		ip.WriteString(item.ClientIP)
		req.WriteString(item.RequestID)
		matches.WriteString(item.Matches)
	}
	sum.Policy = policy.String()
	sum.Route = route.String()
	sum.Host = host.String()
	sum.Method = method.String()
	sum.Path = path.String()
	sum.ClientIP = ip.String()
	sum.RequestID = req.String()
	sum.Matches = matches.String()
	if sum.Schema == "" {
		sum.Schema = SchemaV2
	}
	if len(sum.Rules) == 0 && sum.Matches != "" {
		rules, err := DecodeMatches(sum.Matches)
		if err != nil {
			return Summary{}, err
		}
		sum.Rules = rules
	}
	return sum, nil
}

// Parse reads a v1 or v2 line. A v2 line that only has matches is decoded
// into Rules. A line that already has a rules array keeps that array.
func Parse(line string) (Summary, error) {
	var sum Summary
	if err := unmarshalLogLine(line, &sum); err != nil {
		return Summary{}, err
	}
	if sum.Schema == "" {
		sum.Schema = SchemaV1
	}
	if len(sum.Rules) == 0 && sum.Matches != "" {
		rules, err := DecodeMatches(sum.Matches)
		if err != nil {
			return Summary{}, err
		}
		sum.Rules = rules
	}
	return sum, nil
}

// DecodeMatches reads the url-encoded list the phase-5 rule writes.
// Records are id/severity:variable or, when values are enabled,
// id/severity:variable=value, separated by '~'. A leading '.' is the
// sentinel used so the first SecLang append has a real TX value.
// Targets in the TX collection are CRS control flow and are dropped.
func DecodeMatches(encoded string) ([]RuleHit, error) {
	if encoded == "" || encoded == "." {
		return nil, nil
	}
	raw, err := url.QueryUnescape(encoded)
	if err != nil {
		return nil, fmt.Errorf("matches: %w", err)
	}
	raw = strings.TrimPrefix(raw, ".")
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, "~")
	out := make([]RuleHit, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, rec := range parts {
		hit, ok := parseMatchRecord(rec)
		if !ok || strings.HasPrefix(hit.Variable, "TX:") {
			continue
		}
		key := hit.ID + "\x00" + hit.Variable + "\x00" + hit.Value
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, hit)
	}
	return out, nil
}

func parseMatchRecord(rec string) (RuleHit, bool) {
	idPart, rest, ok := strings.Cut(rec, ":")
	if !ok || rest == "" {
		return RuleHit{}, false
	}
	id, severity, ok := strings.Cut(idPart, "/")
	if !ok || !allDigits(id) {
		return RuleHit{}, false
	}
	variable, value, hasValue := strings.Cut(rest, "=")
	if variable == "" {
		return RuleHit{}, false
	}
	hit := RuleHit{ID: id, Severity: severity, Variable: variable}
	if hasValue {
		hit.Value = value
	}
	return hit, true
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// FromTransaction builds the summary. tx may be interrupted or only scored.
// Rules come from MatchedRules, which is exact. The SecLang line cannot see
// that list and uses matches instead.
func FromTransaction(tx types.Transaction, meta Meta) (string, error) {
	vars, ok := tx.(withVariables)
	if !ok {
		return "", fmt.Errorf("transaction does not expose variables")
	}
	v := vars.Variables()
	event := "kubewaf.block"
	if meta.Action == "detect" {
		event = "kubewaf.detect"
	}
	sum := Summary{
		Schema:     SchemaV2,
		Event:      event,
		Action:     meta.Action,
		Policy:     meta.Policy,
		PolicyKind: meta.PolicyKind,
		Route:      meta.Route,
		Host:       header(v, "Host"),
		Method:     v.RequestMethod().Get(),
		Path:       v.RequestFilename().Get(),
		ClientIP:   v.RemoteAddr().Get(),
		Score:      scoreOf(v),
		Threshold:  txGet(v, "inbound_anomaly_score_threshold"),
		Paranoia:   txGet(v, "blocking_paranoia_level"),
		RequestID:  header(v, "x-request-id"),
		Scores: &AnomalyScores{
			PL1: txGet(v, "inbound_anomaly_score_pl1"),
			PL2: txGet(v, "inbound_anomaly_score_pl2"),
			PL3: txGet(v, "inbound_anomaly_score_pl3"),
			PL4: txGet(v, "inbound_anomaly_score_pl4"),
		},
		Families: &AttackFamilies{
			SQLi:     txGet(v, "sql_injection_score"),
			XSS:      txGet(v, "xss_score"),
			RFI:      txGet(v, "rfi_score"),
			LFI:      txGet(v, "lfi_score"),
			RCE:      txGet(v, "rce_score"),
			PHP:      txGet(v, "php_injection_score"),
			Protocol: txGet(v, "http_violation_score"),
			Session:  txGet(v, "session_fixation_score"),
		},
		Rules: ruleHits(tx, meta.MatchedValues),
	}
	raw, err := json.Marshal(sum)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func scoreOf(v plugintypes.TransactionVariables) string {
	if s := txGet(v, "blocking_inbound_anomaly_score"); s != "" {
		return s
	}
	return txGet(v, "inbound_anomaly_score")
}

func txGet(v plugintypes.TransactionVariables, key string) string {
	return first(v.TX().Get(key))
}

func header(v plugintypes.TransactionVariables, name string) string {
	for _, item := range v.RequestHeaders().FindAll() {
		if strings.EqualFold(item.Key(), name) {
			return item.Value()
		}
	}
	return ""
}

func first(vals []string) string {
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

func ruleHits(tx types.Transaction, values bool) []RuleHit {
	matched := tx.MatchedRules()
	out := make([]RuleHit, 0, len(matched))
	for _, rule := range matched {
		hit := RuleHit{
			ID:  strconv.Itoa(rule.Rule().ID()),
			Msg: rule.Message(),
		}
		if sev := rule.Rule().Severity().String(); sev != "" && sev != "unknown" {
			hit.Severity = sev
		}
		datas := rule.MatchedDatas()
		if len(datas) > 0 {
			hit.Variable = displayVariable(datas[0].Variable().Name(), datas[0].Key())
			if values {
				hit.Value = datas[0].Value()
			}
		}
		for _, tag := range rule.Rule().Tags() {
			const prefix = "paranoia-level/"
			if strings.HasPrefix(tag, prefix) {
				hit.Paranoia = strings.TrimPrefix(tag, prefix)
			}
		}
		if rule.Rule().ID() == 949110 || rule.Rule().ID() == 959100 {
			hit.Disruptive = true
		}
		out = append(out, hit)
	}
	return out
}

func displayVariable(name, key string) string {
	if key != "" {
		return name + ":" + key
	}
	return name
}
