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

package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// Exclusion removes or retargets CRS rules without a SecRule.
// A RuleSet names it. A WAFPolicy may also select one
// in its own namespace with customRules.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:path=exclusions,scope=Namespaced,shortName=excl,categories=waf;security
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Expires",type=date,JSONPath=`.spec.expiresAt`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="(has(self.spec.rules.ids) && size(self.spec.rules.ids) > 0 && (!has(self.spec.rules.tags) || size(self.spec.rules.tags) == 0)) || (has(self.spec.rules.tags) && size(self.spec.rules.tags) > 0 && (!has(self.spec.rules.ids) || size(self.spec.rules.ids) == 0))",message="rules sets ids or tags, not both"
// +kubebuilder:validation:XValidation:rule="!has(self.spec.match) || !has(self.spec.match.paths) || self.spec.match.paths.all(p, (has(p.exact) && size(p.exact) > 0 ? 1 : 0) + (has(p.prefix) && size(p.prefix) > 0 ? 1 : 0) + (has(p.regex) && size(p.regex) > 0 ? 1 : 0) == 1)",message="each path sets exactly one of exact, prefix, or regex"
type Exclusion struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ExclusionSpec   `json:"spec"`
	Status ExclusionStatus `json:"status,omitempty"`
}

// ExclusionSpec is one exclusion.
type ExclusionSpec struct {
	// Reason is why this exclusion exists.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	Reason string `json:"reason"`

	// ExpiresAt drops the exclusion from the bundle after this time.
	// +optional
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`

	// Rules selects CRS rules by id or by tag.
	Rules ExclusionRules `json:"rules"`

	// Match limits the exclusion to paths and methods. Empty means every request.
	// +optional
	Match *ExclusionMatch `json:"match,omitempty"`

	// Targets are collection:key variables to drop, for example ARGS:c.
	// Empty removes the whole rule. A bare collection such as ARGS is rejected.
	// +optional
	// +kubebuilder:validation:MaxItems=32
	Targets []string `json:"targets,omitempty"`

	// AllowedNamespaces selects namespaces that may reference this Exclusion.
	// Same, the default, allows only this object's namespace. All allows every
	// namespace. Selector allows namespaces whose labels match selector.
	// The Exclusion's own namespace is always allowed.
	// +optional
	// +kubebuilder:default={from: Same}
	AllowedNamespaces AllowedNamespaces `json:"allowedNamespaces,omitempty"`
}

// ExclusionRules is ids or tags, not both.
type ExclusionRules struct {
	// +optional
	// +kubebuilder:validation:MaxItems=64
	IDs []int32 `json:"ids,omitempty"`
	// +optional
	// +kubebuilder:validation:MaxItems=64
	Tags []string `json:"tags,omitempty"`
}

// ExclusionMatch narrows where an exclusion applies.
type ExclusionMatch struct {
	// +optional
	// +kubebuilder:validation:MaxItems=16
	Paths []ExclusionPath `json:"paths,omitempty"`
	// Methods limits the match to these request methods.
	// WebDAV methods used by CardDAV and CalDAV are included, plus ACL,
	// SEARCH, and the HTTP QUERY method.
	// +optional
	// +kubebuilder:validation:MaxItems=21
	// +kubebuilder:validation:items:Enum=GET;POST;PUT;PATCH;DELETE;HEAD;OPTIONS;TRACE;CONNECT;PROPFIND;PROPPATCH;MKCOL;COPY;MOVE;LOCK;UNLOCK;REPORT;MKCALENDAR;ACL;SEARCH;QUERY
	Methods []string `json:"methods,omitempty"`
}

// ExclusionPath is one exact path, prefix, or regex.
type ExclusionPath struct {
	// +optional
	// +kubebuilder:validation:MaxLength=512
	Exact string `json:"exact,omitempty"`
	// +optional
	// +kubebuilder:validation:MaxLength=512
	Prefix string `json:"prefix,omitempty"`
	// +optional
	// +kubebuilder:validation:MaxLength=512
	Regex string `json:"regex,omitempty"`
}

// ExclusionStatus reports whether the exclusion is compiled or expired.
type ExclusionStatus struct {
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// RuleID is the generated phase-1 id when match is set.
	// +optional
	RuleID int32 `json:"ruleID,omitempty"`
}

// +kubebuilder:object:root=true
type ExclusionList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Exclusion `json:"items"`
}
