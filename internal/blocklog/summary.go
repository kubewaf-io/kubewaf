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

// Package blocklog formats one JSON object for a blocked or detected request.
// Composer does not print this object yet. The phase-5 SecRule kubeWAF emits
// carries the same field names, and a unit test builds the full line, including
// matched rules, from a Coraza transaction.
package blocklog

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// withVariables is implemented by Coraza's transaction. The public Transaction
// interface does not expose the collections.
type withVariables interface {
	Variables() plugintypes.TransactionVariables
}

// Summary is the stable block log. Every value is a string so the SecLang
// macro line and this encoder use one schema. rules is present when the
// caller has the transaction; the SecLang line leaves it empty because a
// directive cannot list rules that have not matched yet.
type Summary struct {
	Event      string    `json:"event"`
	Action     string    `json:"action"`
	Policy     string    `json:"policy"`
	PolicyKind string    `json:"policy_kind"`
	Route      string    `json:"route"`
	Host       string    `json:"host"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	ClientIP   string    `json:"client_ip"`
	Score      string    `json:"score"`
	Threshold  string    `json:"threshold"`
	Paranoia   string    `json:"paranoia"`
	RequestID  string    `json:"request_id"`
	Rules      []RuleHit `json:"rules"`
}

// RuleHit is one matched rule, not the final deny rule alone.
type RuleHit struct {
	ID         string `json:"id"`
	Msg        string `json:"msg"`
	Variable   string `json:"variable"`
	Paranoia   string `json:"paranoia,omitempty"`
	Disruptive bool   `json:"disruptive,omitempty"`
}

// Meta is the policy identity baked into the line. Request fields come from the transaction.
type Meta struct {
	Action     string
	Policy     string
	PolicyKind string
	Route      string
}

// FromTransaction builds the summary. tx may be interrupted or only scored.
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
		Event:      event,
		Action:     meta.Action,
		Policy:     meta.Policy,
		PolicyKind: meta.PolicyKind,
		Route:      meta.Route,
		Host:       header(v, "Host"),
		Method:     v.RequestMethod().Get(),
		Path:       v.RequestFilename().Get(),
		ClientIP:   v.RemoteAddr().Get(),
		Score:      first(v.TX().Get("inbound_anomaly_score")),
		Threshold:  first(v.TX().Get("inbound_anomaly_score_threshold")),
		Paranoia:   first(v.TX().Get("blocking_paranoia_level")),
		RequestID:  header(v, "x-request-id"),
		Rules:      ruleHits(tx),
	}
	raw, err := json.Marshal(sum)
	if err != nil {
		return "", err
	}
	return string(raw), nil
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

func ruleHits(tx types.Transaction) []RuleHit {
	matched := tx.MatchedRules()
	out := make([]RuleHit, 0, len(matched))
	for _, rule := range matched {
		hit := RuleHit{
			ID:  strconv.Itoa(rule.Rule().ID()),
			Msg: rule.Message(),
		}
		datas := rule.MatchedDatas()
		if len(datas) > 0 {
			hit.Variable = displayVariable(datas[0].Variable().Name(), datas[0].Key())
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
	switch strings.ToUpper(name) {
	case "REQUEST_COOKIES", "RESPONSE_COOKIES":
		if key != "" {
			return "cookie " + key
		}
		return "cookie"
	case "ARGS", "ARGS_GET", "ARGS_POST":
		if key != "" {
			return "arg " + key
		}
		return "arg"
	case "REQUEST_HEADERS":
		if key != "" {
			return "header " + key
		}
		return "header"
	default:
		if key != "" {
			return strings.ToLower(name) + " " + key
		}
		return name
	}
}
