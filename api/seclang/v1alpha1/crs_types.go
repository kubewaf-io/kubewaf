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

// CRS is a reusable CRS setup. A RuleSet names it. When several sources set
// CRS tuning for one Protection, the highest precedence wins and replaces
// the others entirely. Precedence is inline Protection.spec.crs, then a CRS
// reached through a RuleSet in the Protection's namespace, then a CRS reached
// through a RuleSet in another namespace. The RuleSet that names the CRS
// decides that level, not the namespace of the CRS object. Two CRS objects
// at the winning level are a conflict. Only the winner's setvars are emitted
// before Include @owasp_crs.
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
}

// +kubebuilder:object:root=true
type CRSList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []CRS `json:"items"`
}
