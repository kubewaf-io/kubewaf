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

package resolve

import (
	"fmt"
	"strings"

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
)

// OneCRS returns the single CRS setup for a Protection.
// Inline spec.crs and resolved CRS objects do not combine. Two resolved
// objects are a conflict. Removals on the inline object are not added to a
// referenced CRS.
func OneCRS(inline *seclangv1alpha1.CRSSpec, found []seclangv1alpha1.CRS) (*seclangv1alpha1.CRSSpec, error) {
	if inline != nil && len(found) > 0 {
		return nil, &Error{Reason: ReasonCRSConflict, Message: fmt.Sprintf(
			"spec.crs and CRS %s both set CRS settings", crsNames(found))}
	}
	if len(found) > 1 {
		return nil, &Error{Reason: ReasonCRSConflict, Message: "more than one CRS object: " + crsNames(found)}
	}
	if len(found) == 1 {
		spec := found[0].Spec
		return &spec, nil
	}
	return inline, nil
}

func crsNames(found []seclangv1alpha1.CRS) string {
	parts := make([]string, len(found))
	for i, obj := range found {
		parts[i] = obj.Namespace + "/" + obj.Name
	}
	return strings.Join(parts, ", ")
}
