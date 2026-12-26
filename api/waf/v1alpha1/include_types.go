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

import (
	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Include is one SecLang Include directive.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:path=includes,scope=Namespaced,shortName=inc,categories=waf;security
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Placement",type=string,JSONPath=`.spec.placement`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="(has(self.spec.virtualPath) && size(self.spec.virtualPath) > 0 && !has(self.spec.configMapRef)) || ((!has(self.spec.virtualPath) || size(self.spec.virtualPath) == 0) && has(self.spec.configMapRef))",message="set exactly one of virtualPath or configMapRef"
type Include struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   IncludeSpec                   `json:"spec"`
	Status seclangv1alpha1.SecLangStatus `json:"status,omitempty"`
}

// IncludeSpec is one Include.
// A virtual path is a module-embedded file such as @crs-setup.conf or @owasp_crs/*.conf.
// A ConfigMap key is copied into the compiled directives.
// A glob is legal only on a virtual path.
type IncludeSpec struct {
	// +optional
	// +kubebuilder:default=1000
	Order int32 `json:"order,omitempty"`
	// +optional
	// +kubebuilder:default=AfterCRS
	// +kubebuilder:validation:Enum=BeforeCRS;AfterCRS
	Placement seclangv1alpha1.Placement `json:"placement,omitempty"`
	// +optional
	// +kubebuilder:validation:Pattern=`^[A-Za-z_][A-Za-z0-9_-]*$`
	// +kubebuilder:validation:MaxLength=64
	MarkerAfter string `json:"markerAfter,omitempty"`

	// VirtualPath is a module-embedded path. It must start with @.
	// One * glob is allowed, as in @owasp_crs/*.conf.
	// +optional
	// +kubebuilder:validation:Pattern=`^@[A-Za-z0-9][A-Za-z0-9._/-]*(\*[A-Za-z0-9._/-]*)?$`
	// +kubebuilder:validation:MaxLength=256
	VirtualPath string `json:"virtualPath,omitempty"`

	// ConfigMapRef selects SecLang file content. The key cannot contain a glob.
	// +optional
	ConfigMapRef *ConfigMapKeyRef `json:"configMapRef,omitempty"`

	// AllowedNamespaces selects namespaces that may reference this Include.
	// Same, the default, allows only this object's namespace. All allows every
	// namespace. Selector allows namespaces whose labels match selector.
	// The Include's own namespace is always allowed.
	// +optional
	// +kubebuilder:default={from: Same}
	AllowedNamespaces AllowedNamespaces `json:"allowedNamespaces,omitempty"`
}

// ConfigMapKeyRef names a key in a ConfigMap in the same namespace.
type ConfigMapKeyRef struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9._-]*$`
	Key string `json:"key"`
}

// +kubebuilder:object:root=true
type IncludeList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Include `json:"items"`
}

// RuleSelector picks objects in one namespace.
type RuleSelector struct {
	// +kubebuilder:validation:Enum=SecRule;SecAction;Include;Exclusion;CrowdSecCollection
	Kind string `json:"kind"`
	// Name and Selector are mutually exclusive. One is required.
	// +optional
	Name string `json:"name,omitempty"`
	// +optional
	Selector *metav1.LabelSelector `json:"selector,omitempty"`
}

// LoggingSpec is the per-policy log knob. It is SecLang, not the process logger.
type LoggingSpec struct {
	// Level Normal (the default) sets SecDebugLogLevel 0 so collection-miss warnings stay quiet.
	// Debug sets SecDebugLogLevel 4 and those warnings show up.
	// +optional
	// +kubebuilder:default=Normal
	// +kubebuilder:validation:Enum=Normal;Debug
	Level string `json:"level,omitempty"`

	// MatchedValues appends the matched value to each matches record.
	// That value is request data. Leave it unset to log only the variable name.
	// +optional
	MatchedValues bool `json:"matchedValues,omitempty"`

	// Audit turns on Coraza audit records. Unset, or engine Off, emits no
	// SecAudit* directives, which keeps composer before 0.18 working.
	// RelevantOnly and On need composer 0.18 or newer: they emit
	// SecAuditLogType envoy so records are written as waf-audit lines.
	// +optional
	Audit *AuditSpec `json:"audit,omitempty"`
}

// AuditSpec is the Coraza audit engine for one WAFPolicy.
type AuditSpec struct {
	// Engine Off (the default) emits nothing. RelevantOnly and On emit
	// SecAuditEngine and SecAuditLogType envoy.
	// +optional
	// +kubebuilder:default=Off
	// +kubebuilder:validation:Enum=Off;RelevantOnly;On
	Engine string `json:"engine,omitempty"`

	// Parts is SecAuditLogParts. Allowed letters are A, H, K, and Z.
	// Header, body, and uploaded-file parts B, C, D, E, F, G, I, and J are rejected.
	// Unset leaves @coraza.conf's SecAuditLogParts in place.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=16
	// +kubebuilder:validation:Pattern=`^[AHKZ]+$`
	Parts string `json:"parts,omitempty"`
}

// MetricsSpec is the composer filter metrics and metadata knob.
// Both fields default false. False or unset omits the matching JSON key so
// composer 0.13 and 0.16 keep accepting the filter. True needs composer 0.18
// or newer. authority_label stays route_name and is not a field here.
type MetricsSpec struct {
	// RuleMatches emits metrics.rule_matches and enables the waf_rule_matched counter.
	// +optional
	RuleMatches bool `json:"ruleMatches,omitempty"`

	// MatchedRulesMetadata emits metadata.matched_rules and fills
	// io.builtonenvoy.waf matched_rules dynamic metadata.
	// +optional
	MatchedRulesMetadata bool `json:"matchedRulesMetadata,omitempty"`
}

// DataFile is one file body the compiler can mount for an operator.
type DataFile struct {
	Name         string           `json:"name"`
	Content      string           `json:"content,omitempty"`
	ConfigMapRef *ConfigMapKeyRef `json:"configMapRef,omitempty"`
}

// DefaultAction is one SecDefaultAction phase the compiler may emit.
type DefaultAction struct {
	Phase   int    `json:"phase"`
	Actions string `json:"actions"`
}
