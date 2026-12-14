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

const (
	// GroupName is the API group for WAFPolicy and the objects it attaches.
	GroupName = "waf.kubewaf.io"

	KindRuleSet            = "RuleSet"
	KindInclude            = "Include"
	KindCRS                = "CRS"
	KindExclusion          = "Exclusion"
	KindCrowdSecCollection = "CrowdSecCollection"
)

// ObjectRef is one ordered entry in RuleSet.spec.ruleRefs or WAFPolicy.spec.ruleSetRefs.
// Group and kind are an allow-list. There is no apiVersion or version.
// Exactly one of name or selector is set.
// A selector is evaluated only in the containing object's own namespace, so it
// cannot set namespace.
// Namespace on a named ref defaults to the referrer's namespace.
type ObjectRef struct {
	// +kubebuilder:validation:Enum=seclang.kubewaf.io;waf.kubewaf.io
	Group string `json:"group"`

	// +kubebuilder:validation:Enum=RuleSet;SecRule;SecAction;Include;CRS;Exclusion;CrowdSecCollection
	Kind string `json:"kind"`

	// Name and Selector are mutually exclusive.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Name string `json:"name,omitempty"`

	// Selector matches labels in the containing object's namespace only.
	// +optional
	Selector *metav1.LabelSelector `json:"selector,omitempty"`

	// Namespace is the target namespace for a named object.
	// Empty means the referrer's namespace.
	// +optional
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Namespace string `json:"namespace,omitempty"`
}

// RuleSet is an ordered list of rule references.
// References compose: a base set, a java set that includes base, and a
// java-frontend set that includes java. Each hop is resolved on its own.
// Another namespace may reference this RuleSet only when spec.allowedNamespaces
// permits that namespace. SecRule and SecAction names stay in the referrer's
// namespace. A CRS, Include, Exclusion, or CrowdSecCollection in another
// namespace is permitted by that object's own allowedNamespaces.
// +kubebuilder:object:root=true
// +kubebuilder:resource:path=rulesets,scope=Namespaced,shortName=rs,categories=waf;security
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="self.spec.ruleRefs.all(r, (has(r.name) && size(r.name) > 0 && !has(r.selector)) || ((!has(r.name) || size(r.name) == 0) && has(r.selector)))",message="each ruleRef sets name or selector, not both"
// +kubebuilder:validation:XValidation:rule="self.spec.ruleRefs.all(r, !has(r.selector) || !has(r.namespace) || size(r.namespace) == 0)",message="a selector stays in this namespace"
// +kubebuilder:validation:XValidation:rule="self.spec.ruleRefs.all(r, (r.kind in ['SecRule','SecAction'] && r.group == 'seclang.kubewaf.io') || (r.kind in ['RuleSet','Include','CRS','Exclusion','CrowdSecCollection'] && r.group == 'waf.kubewaf.io'))",message="group must match the kind"
type RuleSet struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec RuleSetSpec `json:"spec"`
}

// RuleSetSpec is the ordered reference list and who may reference it.
type RuleSetSpec struct {
	// AllowedNamespaces selects namespaces that may reference this RuleSet.
	// Same, the default, allows only this object's namespace. All allows every
	// namespace. Selector allows namespaces whose labels match selector.
	// The RuleSet's own namespace is always allowed.
	// +optional
	// +kubebuilder:default={from: Same}
	AllowedNamespaces AllowedNamespaces `json:"allowedNamespaces,omitempty"`

	// RuleRefs are expanded in order. Selector matches are ordered by name.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	RuleRefs []ObjectRef `json:"ruleRefs"`
}

// +kubebuilder:object:root=true
type RuleSetList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []RuleSet `json:"items"`
}
