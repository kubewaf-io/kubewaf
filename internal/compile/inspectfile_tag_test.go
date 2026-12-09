//go:build coraza.disabled_operators.inspectFile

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
	"testing"

	coraza "github.com/corazawaf/coraza/v3"
)

// TestInspectFileOperatorDisabled checks the Coraza build tag that a composer
// image must be built with. The default module build still registers the operator.
func TestInspectFileOperatorDisabled(t *testing.T) {
	_, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecRuleEngine On\nSecRule ARGS \"@inspectFile /bin/true\" \"id:1,phase:1,pass,nolog\"\n"))
	if err == nil {
		t.Fatal("inspectFile was accepted with coraza.disabled_operators.inspectFile")
	}
}
