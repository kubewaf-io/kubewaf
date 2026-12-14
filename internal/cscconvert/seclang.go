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
	"regexp"
	"strconv"
	"strings"

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	"github.com/kubewaf-io/kubewaf/internal/compile"
	"github.com/kubewaf-io/kubewaf/internal/crowdsec"
)

const (
	directiveRule   = "SecRule"
	directiveAction = "SecAction"
	directiveMarker = "SecMarker"
)

var selectorToken = regexp.MustCompile(`^[A-Za-z0-9_./|*^+?()\[\]{}=~!-]{1,256}$`)

// parsedFile is the SecLang from one modsec file that the operator can admit.
type parsedFile struct {
	rules   []seclangv1alpha1.SecRule
	actions []seclangv1alpha1.SecAction
	text    string
	notes   []string
}

// parseModSec turns one file into SecRule and SecAction objects.
// A disallowed directive or a reserved id is a hard error.
// A rule the SecRule schema cannot represent is listed in notes and omitted.
func parseModSec(body, owner string, place seclangv1alpha1.Placement, order int32, files map[string]string) (parsedFile, error) {
	var out parsedFile
	var current *seclangv1alpha1.SecRule
	var last *seclangv1alpha1.SecRule
	flush := func() {
		if current == nil {
			return
		}
		rule := *current
		current = nil
		if err := finishRule(&rule, files); err != nil {
			out.notes = append(out.notes, fmt.Sprintf("%s id %d: %s", owner, rule.Spec.Metadata.ID, err.Error()))
			return
		}
		out.rules = append(out.rules, rule)
		last = &out.rules[len(out.rules)-1]
	}
	for _, stmt := range statements(body) {
		kind, rest := splitKind(stmt)
		switch kind {
		case directiveMarker:
			flush()
			name := strings.Trim(strings.TrimSpace(rest), `"'`)
			if last == nil || last.Spec.MarkerAfter != "" || compileMarker(name) != nil {
				out.notes = append(out.notes, owner+": skipped SecMarker "+name)
				continue
			}
			last.Spec.MarkerAfter = name
		case directiveAction:
			flush()
			action, err := parseAction(rest, place, order)
			if err != nil {
				out.notes = append(out.notes, owner+": "+err.Error())
				continue
			}
			out.actions = append(out.actions, action)
		case directiveRule:
			link, meta, chained, err := parseRule(rest)
			if err != nil {
				if current != nil {
					current = nil
					out.notes = append(out.notes, owner+": dropped an open chain")
				}
				out.notes = append(out.notes, owner+": "+err.Error())
				continue
			}
			if current == nil {
				current = &seclangv1alpha1.SecRule{
					Spec: seclangv1alpha1.SecRuleSpec{
						Order: order, Placement: place, Metadata: meta, Chain: []seclangv1alpha1.ChainLink{link},
					},
				}
			} else {
				current.Spec.Chain = append(current.Spec.Chain, link)
			}
			if !chained {
				flush()
			}
		default:
			flush()
			if kind != "" {
				out.notes = append(out.notes, owner+": skipped "+kind)
			}
		}
	}
	flush()
	var lines []string
	for i := range out.rules {
		text, err := compile.EmitRule(&out.rules[i])
		if err != nil {
			return parsedFile{}, err
		}
		lines = append(lines, text)
	}
	for i := range out.actions {
		text, err := compile.EmitAction(&out.actions[i])
		if err != nil {
			return parsedFile{}, err
		}
		lines = append(lines, text)
	}
	out.text = strings.Join(lines, "\n")
	return out, nil
}

func compileMarker(name string) error {
	if name == "" || len(name) > 64 || !regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`).MatchString(name) {
		return fmt.Errorf("marker")
	}
	return nil
}

func finishRule(rule *seclangv1alpha1.SecRule, files map[string]string) error {
	if len(rule.Spec.Chain) == 0 || len(rule.Spec.Chain) > 16 {
		return fmt.Errorf("chain length %d is outside 1..16", len(rule.Spec.Chain))
	}
	id := rule.Spec.Metadata.ID
	if id < 1 || id > 2147483647 {
		return fmt.Errorf("id %d is outside 1..2147483647", id)
	}
	if crowdsec.ReservedID(uint32(id)) {
		return fmt.Errorf("rule id %d is reserved by kubeWAF", id)
	}
	for i := range rule.Spec.Chain {
		if err := inlineOperator(&rule.Spec.Chain[i].Operator, files); err != nil {
			return err
		}
	}
	text, err := compile.EmitRule(rule)
	if err != nil {
		return err
	}
	if err := compile.CheckBundle(compile.Bundle{After: text}); err != nil {
		return err
	}
	if err := compile.Parse(text); err != nil {
		return err
	}
	return nil
}

func parseAction(rest string, place seclangv1alpha1.Placement, order int32) (seclangv1alpha1.SecAction, error) {
	body := rest
	if rest != "" && (rest[0] == '"' || rest[0] == '\'') {
		quoted, _, err := readQuoted(rest)
		if err != nil {
			return seclangv1alpha1.SecAction{}, err
		}
		body = quoted
	}
	meta, trans, actions, chained, err := parseActionList(body)
	if err != nil {
		return seclangv1alpha1.SecAction{}, err
	}
	if chained {
		return seclangv1alpha1.SecAction{}, fmt.Errorf("SecAction cannot chain")
	}
	if crowdsec.ReservedID(uint32(meta.ID)) {
		return seclangv1alpha1.SecAction{}, fmt.Errorf("rule id %d is reserved by kubeWAF", meta.ID)
	}
	action := seclangv1alpha1.SecAction{
		Spec: seclangv1alpha1.SecActionSpec{
			Order: order, Placement: place, Metadata: meta, Transformations: trans, Actions: actions,
		},
	}
	text, err := compile.EmitAction(&action)
	if err != nil {
		return seclangv1alpha1.SecAction{}, err
	}
	if err := compile.Parse(text); err != nil {
		return seclangv1alpha1.SecAction{}, err
	}
	return action, nil
}

func parseRule(rest string) (seclangv1alpha1.ChainLink, seclangv1alpha1.Metadata, bool, error) {
	targets, opText, actions, err := splitRule(rest)
	if err != nil {
		return seclangv1alpha1.ChainLink{}, seclangv1alpha1.Metadata{}, false, err
	}
	link := seclangv1alpha1.ChainLink{}
	link.Targets, err = parseTargets(targets)
	if err != nil {
		return seclangv1alpha1.ChainLink{}, seclangv1alpha1.Metadata{}, false, err
	}
	link.Operator, err = parseOperator(opText)
	if err != nil {
		return seclangv1alpha1.ChainLink{}, seclangv1alpha1.Metadata{}, false, err
	}
	meta, trans, acts, chained, err := parseActionList(actions)
	if err != nil {
		return seclangv1alpha1.ChainLink{}, seclangv1alpha1.Metadata{}, false, err
	}
	link.Transformations = trans
	link.Actions = acts
	return link, meta, chained, nil
}

func splitRule(in string) (string, string, string, error) {
	in = strings.TrimSpace(in)
	opAt := -1
	opRest := ""
	for i := 0; i < len(in); i++ {
		if in[i] != ' ' && in[i] != '\t' {
			continue
		}
		j := i
		for j < len(in) && (in[j] == ' ' || in[j] == '\t') {
			j++
		}
		if j < len(in) && (in[j] == '@' || in[j] == '!' || in[j] == '"' || in[j] == '\'') {
			opAt = i
			opRest = strings.TrimSpace(in[j:])
			break
		}
	}
	if opAt < 0 {
		return "", "", "", fmt.Errorf("SecRule has no operator")
	}
	return splitRuleCopy(strings.TrimSpace(in[:opAt]), opRest)
}

func splitRuleCopy(targets, rest string) (string, string, string, error) {
	if targets == "" {
		return "", "", "", fmt.Errorf("SecRule has no targets")
	}
	var op string
	var err error
	if rest[0] == '"' || rest[0] == '\'' {
		op, rest, err = takeQuoted(rest)
		if err != nil {
			return "", "", "", err
		}
	} else {
		sp := strings.IndexAny(rest, " \t")
		if sp < 0 {
			return targets, rest, "", nil
		}
		op = rest[:sp]
		rest = strings.TrimSpace(rest[sp:])
	}
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return targets, op, "", nil
	}
	if rest[0] == '"' || rest[0] == '\'' {
		actions, _, err := takeQuoted(rest)
		if err != nil {
			return "", "", "", err
		}
		return targets, op, actions, nil
	}
	return targets, op, rest, nil
}

func takeQuoted(s string) (string, string, error) {
	body, n, err := readQuoted(s)
	if err != nil {
		return "", "", err
	}
	return body, strings.TrimSpace(s[n:]), nil
}

func readQuoted(s string) (string, int, error) {
	if s == "" {
		return "", 0, fmt.Errorf("unterminated quote")
	}
	q := s[0]
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && s[i+1] != '\n' {
			b.WriteByte(s[i+1])
			i++
			continue
		}
		if s[i] == q {
			return b.String(), i + 1, nil
		}
		b.WriteByte(s[i])
	}
	return "", 0, fmt.Errorf("unterminated quote")
}

func parseTargets(s string) ([]seclangv1alpha1.Target, error) {
	parts := strings.Split(s, "|")
	out := make([]seclangv1alpha1.Target, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("empty target")
		}
		t := seclangv1alpha1.Target{}
		for len(part) > 0 && (part[0] == '&' || part[0] == '!') {
			if part[0] == '&' {
				t.Count = true
			} else {
				t.Exclude = true
			}
			part = part[1:]
		}
		name, sel, ok := strings.Cut(part, ":")
		if !seclangv1alpha1.KnownVariable(seclangv1alpha1.VariableName(name)) {
			return nil, fmt.Errorf("unknown variable %s", name)
		}
		t.Name = seclangv1alpha1.VariableName(name)
		if ok {
			if !selectorToken.MatchString(sel) {
				return nil, fmt.Errorf("selector %q is not a single token", sel)
			}
			t.Selector = sel
		}
		if t.Count && t.Exclude {
			return nil, fmt.Errorf("target %s sets exclude and count", name)
		}
		out = append(out, t)
	}
	if len(out) == 0 || len(out) > 32 {
		return nil, fmt.Errorf("target count %d is outside 1..32", len(out))
	}
	return out, nil
}

func parseOperator(s string) (seclangv1alpha1.Operator, error) {
	s = strings.TrimSpace(s)
	neg := strings.HasPrefix(s, "!")
	if neg {
		s = strings.TrimSpace(strings.TrimPrefix(s, "!"))
	}
	if !strings.HasPrefix(s, "@") {
		return seclangv1alpha1.Operator{}, fmt.Errorf("operator %q has no @", s)
	}
	name, value, _ := strings.Cut(strings.TrimPrefix(s, "@"), " ")
	value = strings.TrimSpace(value)
	opName := seclangv1alpha1.OperatorName(name)
	if _, ok := seclangv1alpha1.CanonicalOperator(opName); !ok {
		return seclangv1alpha1.Operator{}, fmt.Errorf("unknown operator %s", name)
	}
	if len(value) > 4096 {
		return seclangv1alpha1.Operator{}, fmt.Errorf("operator value is longer than 4096")
	}
	return seclangv1alpha1.Operator{Negate: neg, Name: opName, Value: value}, nil
}

type actionBuild struct {
	meta        seclangv1alpha1.Metadata
	trans       []seclangv1alpha1.Transformation
	actions     seclangv1alpha1.Actions
	chained     bool
	seenDisrupt bool
}

func parseActionList(s string) (seclangv1alpha1.Metadata, []seclangv1alpha1.Transformation, *seclangv1alpha1.Actions, bool, error) {
	var b actionBuild
	for _, raw := range splitComma(s) {
		token := strings.TrimSpace(raw)
		if token == "" {
			continue
		}
		key, value, hasValue := strings.Cut(token, ":")
		key = strings.ToLower(strings.TrimSpace(key))
		if hasValue {
			value = unquoteAction(value)
		}
		if err := b.add(key, value); err != nil {
			return seclangv1alpha1.Metadata{}, nil, nil, false, err
		}
	}
	if len(b.meta.Tags) > 32 {
		return seclangv1alpha1.Metadata{}, nil, nil, false, fmt.Errorf("more than 32 tags")
	}
	if len(b.trans) > 16 {
		return seclangv1alpha1.Metadata{}, nil, nil, false, fmt.Errorf("more than 16 transformations")
	}
	if len(b.actions.NonDisruptive) > 32 {
		return seclangv1alpha1.Metadata{}, nil, nil, false, fmt.Errorf("more than 32 actions")
	}
	acts := &b.actions
	if acts.Disruptive == nil && len(acts.Flow) == 0 && len(acts.Data) == 0 && len(acts.NonDisruptive) == 0 {
		acts = nil
	}
	return b.meta, b.trans, acts, b.chained, nil
}

func (b *actionBuild) add(key, value string) error {
	switch key {
	case "id", "phase", "msg", "severity", "tag", "rev", "ver", "maturity", "accuracy", "t":
		return b.addMeta(key, value)
	default:
		return b.addEffect(key, value)
	}
}

func (b *actionBuild) addMeta(key, value string) error {
	switch key {
	case "id":
		n, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("id %q", value)
		}
		b.meta.ID = n
	case "phase":
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > 5 {
			return fmt.Errorf("phase %q", value)
		}
		b.meta.Phase = n
	case "msg":
		if len(value) > 2048 {
			return fmt.Errorf("msg is longer than 2048")
		}
		b.meta.Message = value
	case "severity":
		b.meta.Severity = value
	case "tag":
		b.meta.Tags = append(b.meta.Tags, value)
	case "rev":
		b.meta.Revision = value
	case "ver":
		b.meta.Version = value
	case "maturity":
		b.meta.Maturity = value
	case "accuracy":
		b.meta.Accuracy = value
	case "t":
		tr := seclangv1alpha1.Transformation(value)
		if _, ok := seclangv1alpha1.CanonicalTransformation(tr); !ok {
			return fmt.Errorf("unknown transformation %s", value)
		}
		b.trans = append(b.trans, tr)
	}
	return nil
}

func (b *actionBuild) addEffect(key, value string) error {
	switch key {
	case "chain":
		b.chained = true
	case "deny", "drop", "block", "pass", "allow", "redirect":
		if b.seenDisrupt {
			return fmt.Errorf("two disruptive actions")
		}
		b.seenDisrupt = true
		b.actions.Disruptive = &seclangv1alpha1.DisruptiveAction{
			Type: seclangv1alpha1.DisruptiveActionType(key), Value: value,
		}
	case "skip", "skipafter":
		flow := seclangv1alpha1.Skip
		if key == "skipafter" {
			flow = seclangv1alpha1.SkipAfter
		}
		b.actions.Flow = append(b.actions.Flow, seclangv1alpha1.FlowAction{Type: flow, Value: value})
	case "status", "xmlns":
		kind := seclangv1alpha1.Status
		if key == "xmlns" {
			kind = seclangv1alpha1.Xmlns
		}
		b.actions.Data = append(b.actions.Data, seclangv1alpha1.DataAction{Type: kind, Value: value})
	default:
		nd := seclangv1alpha1.NonDisruptiveActionType(key)
		if _, ok := seclangv1alpha1.CanonicalNonDisruptive(nd); !ok {
			return fmt.Errorf("%s is not permitted", key)
		}
		b.actions.NonDisruptive = append(b.actions.NonDisruptive, seclangv1alpha1.NonDisruptiveAction{Type: nd, Value: value})
	}
	return nil
}

func splitComma(s string) []string {
	var out []string
	var b strings.Builder
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if q != 0 {
			b.WriteByte(c)
			if c == q {
				q = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			q = c
			b.WriteByte(c)
			continue
		}
		if c == ',' {
			out = append(out, b.String())
			b.Reset()
			continue
		}
		b.WriteByte(c)
	}
	if b.Len() > 0 {
		out = append(out, b.String())
	}
	return out
}

func unquoteAction(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && ((v[0] == '\'' && v[len(v)-1] == '\'') || (v[0] == '"' && v[len(v)-1] == '"')) {
		v = v[1 : len(v)-1]
	}
	return v
}

func statements(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	var b strings.Builder
	var out []string
	var q byte
	flush := func() {
		s := strings.TrimSpace(b.String())
		b.Reset()
		if s != "" {
			out = append(out, s)
		}
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c == '\\' && i+1 < len(text) && text[i+1] == '\n' {
			i++
			continue
		}
		if q != 0 {
			if c == q {
				q = 0
			}
			if c == '\n' {
				b.WriteByte(' ')
				continue
			}
			b.WriteByte(c)
			continue
		}
		if c == '"' || c == '\'' {
			q = c
			b.WriteByte(c)
			continue
		}
		if c == '#' {
			for i+1 < len(text) && text[i+1] != '\n' {
				i++
			}
			continue
		}
		if c == '\n' {
			flush()
			continue
		}
		b.WriteByte(c)
	}
	flush()
	return out
}

func splitKind(stmt string) (string, string) {
	stmt = strings.TrimSpace(stmt)
	i := 0
	for i < len(stmt) && stmt[i] != ' ' && stmt[i] != '\t' {
		i++
	}
	return stmt[:i], strings.TrimSpace(stmt[i:])
}
