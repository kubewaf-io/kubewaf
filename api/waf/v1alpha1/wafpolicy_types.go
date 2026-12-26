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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// WAFPolicy attaches the embedded CRS, optional custom rules, and a local
// rate limit to a Gateway or HTTPRoute. It does not create SecRule objects.
// The controller compiles a SecLang bundle and writes one EnvoyExtensionPolicy.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:path=wafpolicies,scope=Namespaced,shortName=wafp,categories=waf;security
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Mode",type=string,JSONPath=`.spec.mode`
// +kubebuilder:printcolumn:name="Score",type=integer,JSONPath=`.status.score.value`
// +kubebuilder:printcolumn:name="Grade",type=string,JSONPath=`.status.score.grade`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="!has(self.spec.ruleSetRefs) || size(self.spec.ruleSetRefs) <= 16",message="at most 16 ruleSetRefs"
// +kubebuilder:validation:XValidation:rule="!has(self.spec.ruleSetRefs) || self.spec.ruleSetRefs.all(r, r.group == 'waf.kubewaf.io' && r.kind == 'RuleSet' && ((has(r.name) && size(r.name) > 0 && !has(r.selector)) || ((!has(r.name) || size(r.name) == 0) && has(r.selector))) && (!has(r.selector) || !has(r.namespace) || size(r.namespace) == 0))",message="ruleSetRefs are RuleSets, name or selector, selector only in this namespace"
// +kubebuilder:validation:XValidation:rule="self.spec.targetRefs.all(t, t.group == 'gateway.networking.k8s.io' && t.kind in ['Gateway', 'HTTPRoute'])",message="targetRefs must be a Gateway or HTTPRoute in gateway.networking.k8s.io"
// +kubebuilder:validation:XValidation:rule="!has(self.spec.customRules) || self.spec.customRules.all(r, (has(r.name) && size(r.name) > 0 && !has(r.selector)) || ((!has(r.name) || size(r.name) == 0) && has(r.selector)))",message="each custom rule selector sets name or selector, not both"
// +kubebuilder:validation:XValidation:rule="!has(self.spec.rateLimit) || self.spec.rateLimit.all(r, r.targetRef.group == 'gateway.networking.k8s.io' && r.targetRef.kind == 'HTTPRoute')",message="rateLimit targetRef must be an HTTPRoute"
// +kubebuilder:validation:XValidation:rule="!has(self.spec.requestBodyAccessExceptions) || self.spec.requestBodyAccessExceptions.all(e, (has(e.match.paths) && size(e.match.paths) > 0) || (has(e.match.methods) && size(e.match.methods) > 0))",message="each requestBodyAccessExceptions match sets a path or a method"
// +kubebuilder:validation:XValidation:rule="!has(self.spec.requestBodyAccessExceptions) || self.spec.requestBodyAccessExceptions.all(e, !has(e.match.paths) || e.match.paths.all(p, (has(p.exact) && size(p.exact) > 0 ? 1 : 0) + (has(p.prefix) && size(p.prefix) > 0 ? 1 : 0) + (has(p.regex) && size(p.regex) > 0 ? 1 : 0) == 1))",message="each path sets exactly one of exact, prefix, or regex"
type WAFPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   WAFPolicySpec   `json:"spec"`
	Status WAFPolicyStatus `json:"status,omitempty"`
}

// WAFPolicySpec is the developer-facing attachment.
type WAFPolicySpec struct {
	// TargetRefs attach to a Gateway or an HTTPRoute in this namespace.
	// An HTTPRoute WAFPolicy overrides a Gateway WAFPolicy for that route.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	TargetRefs []gatewayv1.LocalPolicyTargetReference `json:"targetRefs"`

	// Mode maps to SecRuleEngine. Blocking is On. DetectionOnly does not deny.
	// +optional
	// +kubebuilder:default=Blocking
	// +kubebuilder:validation:Enum=Blocking;DetectionOnly
	Mode string `json:"mode,omitempty"`

	// Inspection maps to the Coraza module mode.
	// +optional
	// +kubebuilder:default=RequestOnly
	// +kubebuilder:validation:Enum=RequestOnly;Full
	Inspection string `json:"inspection,omitempty"`

	// RequestBodyAccess emits SecRequestBodyAccess.
	// +optional
	// +kubebuilder:default=true
	RequestBodyAccess *bool `json:"requestBodyAccess,omitempty"`

	// RequestBodyAccessExceptions turns request body access off for matching
	// requests. Each entry emits a phase-1 SecRule with ctl:requestBodyAccess=off
	// before Include @owasp_crs. The list applies while requestBodyAccess is true,
	// which is the default. When requestBodyAccess is false, body access is already
	// off and the list is a no-op.
	// +optional
	// +kubebuilder:validation:MaxItems=16
	RequestBodyAccessExceptions []RequestBodyAccessException `json:"requestBodyAccessExceptions,omitempty"`

	// ResponseBodyAccess emits SecResponseBodyAccess.
	// +optional
	// +kubebuilder:default=false
	ResponseBodyAccess *bool `json:"responseBodyAccess,omitempty"`

	// CustomRules selects SecRule, SecAction, Include, Exclusion, and CrowdSecCollection objects in this namespace.
	// They are appended after the CRS include.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	CustomRules []RuleSelector `json:"customRules,omitempty"`

	// RuleSetRefs selects RuleSet objects. They are expanded in order after the
	// CRS include and the built-in pseudo-header exclusion, so a shared preset
	// can hold exclusions. CRS setup comes from a CRS object named by one of
	// these sets. A RuleSet in another namespace is allowed when that RuleSet's
	// allowedNamespaces permits this namespace.
	// +optional
	// +kubebuilder:validation:MaxItems=16
	RuleSetRefs []ObjectRef `json:"ruleSetRefs,omitempty"`

	// RateLimit creates one local Envoy Gateway BackendTrafficPolicy per entry.
	// It is not a SecLang collection. Deleting the WAFPolicy deletes those policies.
	// +optional
	// +kubebuilder:validation:MaxItems=16
	RateLimit []RateLimit `json:"rateLimit,omitempty"`

	// ModuleName is the dynamicModules[].name the platform registered.
	// +optional
	// +kubebuilder:default=composer
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`
	ModuleName string `json:"moduleName,omitempty"`

	// Logging controls Coraza debug noise, the one-line block summary, and
	// optional audit records. Audit RelevantOnly or On needs composer 0.18+.
	// +optional
	Logging *LoggingSpec `json:"logging,omitempty"`

	// Metrics controls composer filter metrics and matched-rule metadata.
	// Enabling either field needs composer 0.18 or newer. Unset keeps the
	// filter JSON that composer 0.13 and 0.16 already accept.
	// +optional
	Metrics *MetricsSpec `json:"metrics,omitempty"`
}

// RequestBodyAccessException skips request body inspection for one match.
type RequestBodyAccessException struct {
	// Reason is why this exception exists.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	Reason string `json:"reason"`

	// Match limits the exception to paths and methods. At least one path or method is required.
	Match ExclusionMatch `json:"match"`
}

// RateLimit is one local BackendTrafficPolicy.
type RateLimit struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Name string `json:"name"`
	// TargetRef is the HTTPRoute this limit applies to.
	TargetRef gatewayv1.LocalPolicyTargetReference `json:"targetRef"`
	// +kubebuilder:validation:Minimum=1
	Requests int32 `json:"requests"`
	// +optional
	// +kubebuilder:default=Second
	// +kubebuilder:validation:Enum=Second;Minute;Hour;Day
	Unit string `json:"unit,omitempty"`
}

// WAFPolicyStatus is the attachment result.
type WAFPolicyStatus struct {
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// +optional
	SecLangHash string `json:"secLangHash,omitempty"`
	// +optional
	RulesLoaded int32 `json:"rulesLoaded,omitempty"`
	// +optional
	ActionsLoaded int32 `json:"actionsLoaded,omitempty"`
	// +optional
	IncludesLoaded int32 `json:"includesLoaded,omitempty"`
	// +optional
	EnvoyExtensionPolicyName string `json:"envoyExtensionPolicyName,omitempty"`
	// +optional
	ConfigMapName string `json:"configMapName,omitempty"`
	// +optional
	ConfigMapNamespace string `json:"configMapNamespace,omitempty"`
	// +optional
	GatewayName string `json:"gatewayName,omitempty"`
	// +optional
	EnvoyProxyNamespace string `json:"envoyProxyNamespace,omitempty"`
	// +optional
	EnvoyProxyName string `json:"envoyProxyName,omitempty"`
	// +optional
	EngineImage string `json:"engineImage,omitempty"`
	// +optional
	CRSVersion string `json:"crsVersion,omitempty"`
	// RateLimitPolicies are the BackendTrafficPolicy names this object owns.
	// +optional
	RateLimitPolicies []string `json:"rateLimitPolicies,omitempty"`
	// Score is the static quality score. Runtime block rates are not included.
	// +optional
	Score *ScoreStatus `json:"score,omitempty"`
	// Findings explain the score. Points are negative for weakenings and positive for config quality.
	// One Exclusion may name 64 rules, so this holds that list plus the config quality lines.
	// The controller truncates to this cap. The score value still counts every finding.
	// +optional
	// +kubebuilder:validation:MaxItems=256
	Findings []Finding `json:"findings,omitempty"`
}

// ScoreStatus is the 0-100 quality score for one generation of the spec.
type ScoreStatus struct {
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=100
	Value int32 `json:"value"`
	// +kubebuilder:validation:Enum=A;B;C;D;F
	Grade              string `json:"grade"`
	ObservedGeneration int64  `json:"observedGeneration"`
}

// Finding is one line in the score breakdown.
type Finding struct {
	// Points is added to the score. Negative points are weakenings.
	// +kubebuilder:validation:Minimum=-100
	// +kubebuilder:validation:Maximum=100
	Points int32 `json:"points"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	Reason string `json:"reason"`
	// RuleID is set when the finding is about one CRS rule.
	// +optional
	// +kubebuilder:validation:Minimum=1
	RuleID *int32 `json:"ruleId,omitempty"`
}

// +kubebuilder:object:root=true
type WAFPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []WAFPolicy `json:"items"`
}

// ObjectName is the bundle and EnvoyExtensionPolicy identity for a WAFPolicy.
// The p- prefix is part of the extension policy name kubewaf-p-<name>.
func ObjectName(name string) string { return "p-" + name }

// RateLimitPolicyName is the BackendTrafficPolicy name for one rate limit entry.
func RateLimitPolicyName(wafpolicy, limit string) string {
	return "kubewaf-ratelimit-" + wafpolicy + "-" + limit
}
