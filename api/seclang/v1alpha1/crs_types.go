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

// CRS is a reusable CRS setup. A RuleSet or ClusterRuleSet names it, and a
// Protection that resolves exactly one CRS uses these settings instead of
// spec.crs. Setvars are emitted before Include @owasp_crs. Removals and
// target updates are emitted after that include, wherever the object sits
// in the RuleSet.
// +kubebuilder:object:root=true
// +kubebuilder:resource:path=crs,scope=Namespaced,shortName=crsc,categories=waf;security
// +kubebuilder:printcolumn:name="Paranoia",type=integer,JSONPath=`.spec.paranoia`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="!has(self.spec.detectionParanoia) || self.spec.detectionParanoia >= self.spec.paranoia",message="detectionParanoia must be greater than or equal to paranoia"
type CRS struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec CRSSpec `json:"spec"`
}

// CRSSpec is the CRS setup shared by a CRS object and Protection.spec.crs.
// Paranoia is tx.blocking_paranoia_level. DetectionParanoia is
// tx.detection_paranoia_level, the level at which rules execute. When
// detection is higher than blocking, the extra rules run and do not add to
// the anomaly score.
type CRSSpec struct {
	// Paranoia sets tx.blocking_paranoia_level.
	// +optional
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=4
	Paranoia int32 `json:"paranoia,omitempty"`

	// DetectionParanoia sets tx.detection_paranoia_level. Empty uses Paranoia.
	// CRS requires this value to be at least Paranoia.
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=4
	DetectionParanoia *int32 `json:"detectionParanoia,omitempty"`

	// InboundAnomalyThreshold sets tx.inbound_anomaly_score_threshold.
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100000
	InboundAnomalyThreshold *int32 `json:"inboundAnomalyThreshold,omitempty"`

	// OutboundAnomalyThreshold sets tx.outbound_anomaly_score_threshold.
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100000
	OutboundAnomalyThreshold *int32 `json:"outboundAnomalyThreshold,omitempty"`

	// RemoveIDs emits SecRuleRemoveById after the CRS include.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	RemoveIDs []int32 `json:"removeIds,omitempty"`

	// RemoveTags emits SecRuleRemoveByTag after the CRS include.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	RemoveTags []string `json:"removeTags,omitempty"`

	// UpdateTargets emits SecRuleUpdateTargetById after the CRS include.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	UpdateTargets []TargetUpdate `json:"updateTargets,omitempty"`
}

// TargetUpdate removes variables from one CRS rule.
type TargetUpdate struct {
	// +kubebuilder:validation:Minimum=1
	ID int32 `json:"id"`
	// Remove is a list of targets, for example ARGS:password. The compiler adds the ! prefix.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	Remove []string `json:"remove"`
}

// +kubebuilder:object:root=true
type CRSList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []CRS `json:"items"`
}
