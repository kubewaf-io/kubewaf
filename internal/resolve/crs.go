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
	"slices"
	"strings"

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
)

// CRSHit is a CRS object and the RuleSet that named it.
// Precedence uses the RuleSet namespace, not the CRS object's namespace.
type CRSHit struct {
	Object           seclangv1alpha1.CRS
	RuleSetNamespace string
	RuleSetName      string
}

// CRSChoice is the winning CRS setup. Lower sources are replaced entirely.
type CRSChoice struct {
	// Spec is a copy of the winner. Nil when the Protection has no CRS source.
	Spec *seclangv1alpha1.CRSSpec
	// Winner is "spec.crs" or "namespace/name". Empty when Spec is nil.
	Winner string
	// Overridden are the CRS objects the winner replaced.
	Overridden []CRSHit
}

const (
	crsLevelRemote = 0
	crsLevelLocal  = 1
)

// SelectCRS picks one CRS source for a Protection.
// Precedence, highest first: inline spec.crs, a CRS reached through a RuleSet
// in the Protection namespace, a CRS reached through a RuleSet in another
// namespace. The winner replaces lower sources entirely. CRSConflict is
// returned only when two CRS objects tie at the highest present level.
func SelectCRS(protectionNamespace string, inline *seclangv1alpha1.CRSSpec, found []CRSHit) (CRSChoice, error) {
	if inline != nil {
		spec := *inline
		return CRSChoice{Spec: &spec, Winner: "spec.crs", Overridden: found}, nil
	}
	best := crsLevelRemote - 1
	var winners, rest []CRSHit
	for _, hit := range found {
		level := crsLevelRemote
		if protectionNamespace != "" && hit.RuleSetNamespace == protectionNamespace {
			level = crsLevelLocal
		}
		switch {
		case level > best:
			rest = append(rest, winners...)
			winners = make([]CRSHit, 1, 2)
			winners[0] = hit
			best = level
		case level == best:
			winners = append(winners, hit)
		default:
			rest = append(rest, hit)
		}
	}
	if len(winners) == 0 {
		return CRSChoice{}, nil
	}
	if len(winners) > 1 {
		return CRSChoice{}, &Error{Reason: ReasonCRSConflict, Message: "CRS objects tie: " + hitNames(winners)}
	}
	spec := winners[0].Object.Spec
	return CRSChoice{
		Spec:       &spec,
		Winner:     winners[0].Object.Namespace + "/" + winners[0].Object.Name,
		Overridden: rest,
	}, nil
}

func hitNames(found []CRSHit) string {
	parts := make([]string, len(found))
	for i, hit := range found {
		parts[i] = hit.Object.Namespace + "/" + hit.Object.Name
	}
	slices.Sort(parts)
	return strings.Join(parts, ", ")
}
