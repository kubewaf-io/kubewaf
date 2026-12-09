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
	"sync"
)

// DefaultProtectedRules are the CRS ids an Exclusion may not remove.
// 949110 and 959100 are the anomaly score denials. 901xxx is CRS setup.
// 980xxx is the kubeWAF summary and other operator rules.
const DefaultProtectedRules = "949110,959100,980000-980999,901000-901999"

type idSpan struct{ start, end int }

var (
	protectedMu    sync.RWMutex
	protectedRules = mustParseProtected(DefaultProtectedRules)
)

// SetProtectedRules replaces the never-excludable id list.
// Each entry is N or N-M, separated by commas.
func SetProtectedRules(spec string) error {
	spans, err := parseProtected(spec)
	if err != nil {
		return err
	}
	protectedMu.Lock()
	protectedRules = spans
	protectedMu.Unlock()
	return nil
}

// ProtectedRule reports whether id is on the never-excludable list.
func ProtectedRule(id int) bool {
	protectedMu.RLock()
	defer protectedMu.RUnlock()
	for _, s := range protectedRules {
		if id >= s.start && id <= s.end {
			return true
		}
	}
	return false
}

func mustParseProtected(spec string) []idSpan {
	spans, err := parseProtected(spec)
	if err != nil {
		panic(err)
	}
	return spans
}

func parseProtected(spec string) ([]idSpan, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, fmt.Errorf("protected rules list is empty")
	}
	var spans []idSpan
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("protected rules list has an empty entry")
		}
		startText, endText, rangeOK := strings.Cut(part, "-")
		start, err := strconv.Atoi(startText)
		if err != nil || start < 1 {
			return nil, fmt.Errorf("protected rule %q is not a positive id", part)
		}
		end := start
		if rangeOK {
			end, err = strconv.Atoi(endText)
			if err != nil || end < start {
				return nil, fmt.Errorf("protected rule range %q is invalid", part)
			}
		}
		spans = append(spans, idSpan{start, end})
	}
	return spans, nil
}
