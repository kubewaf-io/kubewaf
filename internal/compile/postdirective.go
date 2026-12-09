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

package compile

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// ParsePostDirective checks one raw SecLang line from postDirectives.
// SecRuleRemove* and SecRuleUpdateTarget* are syntax-checked without the CRS
// loaded: Coraza's SecRuleUpdateTargetById refuses an id that is not already
// in the configuration, and the webhook does not embed the ruleset.
func ParsePostDirective(line string) error {
	line = strings.TrimSpace(line)
	if line == "" || strings.ContainsAny(line, "\n\r") {
		return fmt.Errorf("%q must be a single line", line)
	}
	name, args, err := splitPostDirective(line)
	if err != nil {
		return fmt.Errorf("%s: %w", line, err)
	}
	switch strings.ToLower(name) {
	case "secruleremovebyid":
		ids, err := ParseRuleIDs(strings.Join(args, " "), false)
		if err != nil {
			return fmt.Errorf("%s: %w", line, err)
		}
		for _, id := range ids {
			if ProtectedRule(id) {
				return fmt.Errorf("%s: cannot change a protected rule", line)
			}
		}
		return nil
	case "secruleremovebytag", "secruleremovebymsg":
		if len(args) == 0 {
			return fmt.Errorf("%s: missing argument", line)
		}
		return nil
	case "secruleupdatetargetbyid":
		return validateUpdateByID(line, args)
	case "secruleupdatetargetbytag", "secruleupdatetargetbymsg":
		return validateUpdateByName(line, name, args)
	default:
		return fmt.Errorf("%s: directive is not allowed", line)
	}
}

// ParsePostDirectives syntax-checks every line and rejects an update of an id
// that an earlier SecRuleRemoveById already dropped.
func ParsePostDirectives(lines []string) error {
	if err := checkExclusionOrder(lines); err != nil {
		return err
	}
	for _, line := range lines {
		if err := ParsePostDirective(line); err != nil {
			return err
		}
	}
	return nil
}

func validateUpdateByID(line string, args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("%s: syntax error: SecRuleUpdateTargetById id \"VARIABLES\"", line)
	}
	vars := unquote(args[len(args)-1])
	if err := requireIDs(args[:len(args)-1]); err != nil {
		return fmt.Errorf("%s: %w", line, err)
	}
	if strings.ContainsAny(vars, "\"\n\r") || vars == "" {
		return fmt.Errorf("%s: target list must be one token", line)
	}
	// One stand-in rule is enough. The id in the user's line is not loaded.
	stub := "SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,nolog\"\nSecRuleUpdateTargetById 1 \"" + vars + "\"\n"
	if err := Parse(stub); err != nil {
		return fmt.Errorf("%s: %w", line, err)
	}
	return nil
}

func validateUpdateByName(line, directive string, args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("%s: syntax error: %s name \"VARIABLES\"", line, directive)
	}
	name := unquote(args[0])
	vars := unquote(args[1])
	if name == "" || vars == "" || strings.ContainsAny(name, "\"\n\r") || strings.ContainsAny(vars, "\"\n\r") {
		return fmt.Errorf("%s: name and target list must be single tokens", line)
	}
	var stub string
	if strings.EqualFold(directive, "SecRuleUpdateTargetByTag") {
		stub = "SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,nolog,tag:" + name + "\"\n" +
			"SecRuleUpdateTargetByTag " + name + " \"" + vars + "\"\n"
	} else {
		stub = "SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,nolog,msg:'" + name + "'\"\n" +
			"SecRuleUpdateTargetByMsg '" + name + "' \"" + vars + "\"\n"
	}
	if err := Parse(stub); err != nil {
		return fmt.Errorf("%s: %w", line, err)
	}
	return nil
}

// maxIDSpan is the widest SecRuleRemoveById / SecRuleUpdateTargetById range
// that is expanded. A whole CRS file fits. A wider span is rejected so a
// single line cannot allocate an unbounded id set.
const maxIDSpan = 10000

// ParseRuleIDs returns every rule id in text.
// dropLastVariable drops a trailing collection:key token, which is the
// variable list on SecRuleUpdateTargetById and not a rule id.
// Text before the first ';' is the id list of ctl:ruleRemoveTargetById.
func ParseRuleIDs(text string, dropLastVariable bool) ([]int, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, fmt.Errorf("missing rule id")
	}
	if i := strings.IndexByte(text, ';'); i >= 0 {
		text = strings.TrimSpace(text[:i])
		dropLastVariable = false
	}
	_, args, err := splitPostDirective("ids " + text)
	if err != nil {
		return nil, err
	}
	if dropLastVariable && len(args) > 0 && variableToken(unquote(args[len(args)-1])) {
		args = args[:len(args)-1]
	}
	if len(args) == 0 {
		return nil, fmt.Errorf("missing rule id")
	}
	var ids []int
	for _, arg := range args {
		part, err := expandID(unquote(arg))
		if err != nil {
			return nil, err
		}
		ids = append(ids, part...)
	}
	return ids, nil
}

func variableToken(s string) bool {
	return strings.Contains(s, ":") || strings.HasPrefix(s, "!")
}

func expandID(token string) ([]int, error) {
	start, end, ranged := strings.Cut(token, "-")
	if !ranged {
		n, err := atoiID(token)
		if err != nil {
			return nil, fmt.Errorf("rule id %q is not a number", token)
		}
		return []int{n}, nil
	}
	s, err1 := atoiID(start)
	e, err2 := atoiID(end)
	if err1 != nil || err2 != nil {
		return nil, fmt.Errorf("rule id range %q is not numeric", token)
	}
	if s > e {
		return nil, fmt.Errorf("invalid range %q", token)
	}
	if e-s > maxIDSpan {
		return nil, fmt.Errorf("rule id range %q is wider than %d", token, maxIDSpan)
	}
	out := make([]int, 0, e-s+1)
	for n := s; n <= e; n++ {
		out = append(out, n)
	}
	return out, nil
}

func atoiID(s string) (int, error) {
	if !decimalID(s) {
		return 0, fmt.Errorf("not a number")
	}
	// bitSize 32 rejects a value that would not fit in the int32 stored on a finding.
	n, err := strconv.ParseInt(s, 10, 32)
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

func requireIDs(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("missing rule id")
	}
	for _, arg := range args {
		if _, err := expandID(unquote(arg)); err != nil {
			return err
		}
	}
	return nil
}

func decimalID(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

func unquote(s string) string {
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// splitDirective splits a SecLang line on whitespace, keeping quoted tokens whole.
func splitPostDirective(line string) (string, []string, error) {
	var args []string
	var b strings.Builder
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			b.WriteByte(c)
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			b.WriteByte(c)
			continue
		}
		if c == ' ' || c == '\t' {
			if b.Len() > 0 {
				args = append(args, b.String())
				b.Reset()
			}
			continue
		}
		b.WriteByte(c)
	}
	if quote != 0 {
		return "", nil, fmt.Errorf("unclosed quote")
	}
	if b.Len() > 0 {
		args = append(args, b.String())
	}
	if len(args) == 0 {
		return "", nil, fmt.Errorf("empty directive")
	}
	return args[0], args[1:], nil
}
