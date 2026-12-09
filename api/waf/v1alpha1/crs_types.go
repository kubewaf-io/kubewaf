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

// CRS is a reusable CRS setup. A RuleSet names it. When several CRS objects
// are reached for one WAFPolicy, the highest precedence wins and replaces
// the others entirely. Precedence is a CRS reached through a RuleSet in the
// WAFPolicy's namespace, then a CRS reached through a RuleSet in another
// namespace. The RuleSet that names the CRS decides that level, not the
// namespace of the CRS object. Two CRS objects at the winning level are a
// conflict. Only the winner's setvars are emitted before Include @owasp_crs.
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

// CRSSpec is the CRS 4.25 setup on a CRS object.
// Each field maps to one tx variable from crs-setup.conf.example. Unset fields
// keep the CRS default and are not emitted. tx.executing_paranoia_level is not
// a CRS 4.25 variable. See docs/crs.md.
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
	// The CRS default is 4.
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100000
	OutboundAnomalyThreshold *int32 `json:"outboundAnomalyThreshold,omitempty"`

	// AnomalyScores sets tx.critical_anomaly_score, tx.error_anomaly_score,
	// tx.warning_anomaly_score, and tx.notice_anomaly_score. CRS defaults are
	// 5, 4, 3, and 2.
	// +optional
	AnomalyScores *AnomalyScores `json:"anomalyScores,omitempty"`

	// EarlyBlocking sets tx.early_blocking. CRS default is 0.
	// +optional
	EarlyBlocking *bool `json:"earlyBlocking,omitempty"`

	// SamplingPercentage sets tx.sampling_percentage. CRS default is 100.
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100
	SamplingPercentage *int32 `json:"samplingPercentage,omitempty"`

	// ReportingLevel sets tx.reporting_level. CRS default is 4.
	// +optional
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=5
	ReportingLevel *int32 `json:"reportingLevel,omitempty"`

	// AllowedMethods sets tx.allowed_methods, space-joined. CRS default is
	// GET HEAD POST OPTIONS.
	// +optional
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=32
	// +kubebuilder:validation:items:Pattern=`^[A-Z][A-Z0-9_-]*$`
	AllowedMethods []string `json:"allowedMethods,omitempty"`

	// AllowedRequestContentTypes sets tx.allowed_request_content_type in the
	// CRS |type| |type| form. Values are lowercase.
	// +optional
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MinLength=3
	// +kubebuilder:validation:items:MaxLength=128
	// +kubebuilder:validation:items:Pattern=`^[a-z0-9][a-z0-9.+-]{0,62}/[a-z0-9][a-z0-9.+-]{0,62}$`
	AllowedRequestContentTypes []string `json:"allowedRequestContentTypes,omitempty"`

	// AllowedRequestContentTypeCharsets sets tx.allowed_request_content_type_charset
	// in the CRS |charset| |charset| form.
	// +optional
	// +kubebuilder:validation:MaxItems=8
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=32
	// +kubebuilder:validation:items:Pattern=`^[a-z0-9][a-z0-9._+-]*$`
	AllowedRequestContentTypeCharsets []string `json:"allowedRequestContentTypeCharsets,omitempty"`

	// AllowedHTTPVersions sets tx.allowed_http_versions, space-joined.
	// CRS default is HTTP/1.0 HTTP/1.1 HTTP/2 HTTP/2.0 HTTP/3 HTTP/3.0.
	// +optional
	// +kubebuilder:validation:MaxItems=8
	// +kubebuilder:validation:items:Pattern=`^HTTP/[0-9]+(\.[0-9]+)?$`
	AllowedHTTPVersions []string `json:"allowedHTTPVersions,omitempty"`

	// RestrictedExtensions sets tx.restricted_extensions. Each entry is an
	// extension such as bak, emitted as .bak/.
	// +optional
	// +kubebuilder:validation:MaxItems=128
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=32
	// +kubebuilder:validation:items:Pattern=`^[A-Za-z0-9][A-Za-z0-9._+-]*$`
	RestrictedExtensions []string `json:"restrictedExtensions,omitempty"`

	// RestrictedHeadersBasic sets tx.restricted_headers_basic. Each entry is a
	// header name, emitted as /name/.
	// +optional
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=64
	// +kubebuilder:validation:items:Pattern=`^[A-Za-z0-9][A-Za-z0-9-]*$`
	RestrictedHeadersBasic []string `json:"restrictedHeadersBasic,omitempty"`

	// RestrictedHeadersExtended sets tx.restricted_headers_extended.
	// +optional
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=64
	// +kubebuilder:validation:items:Pattern=`^[A-Za-z0-9][A-Za-z0-9-]*$`
	RestrictedHeadersExtended []string `json:"restrictedHeadersExtended,omitempty"`

	// ArgLimits sets tx.max_num_args, tx.arg_name_length, tx.arg_length, and
	// tx.total_arg_length. CRS leaves these unset, which means unlimited. The
	// commented crs-setup examples are 255, 100, 400, and 64000.
	// +optional
	ArgLimits *ArgLimits `json:"argLimits,omitempty"`

	// FileLimits sets tx.max_file_size and tx.combined_file_sizes. CRS leaves
	// these unset. The commented examples are both 1048576.
	// +optional
	FileLimits *FileLimits `json:"fileLimits,omitempty"`

	// ValidateUTF8Encoding sets tx.crs_validate_utf8_encoding. CRS default is 0.
	// +optional
	ValidateUTF8Encoding *bool `json:"validateUTF8Encoding,omitempty"`

	// EnforceBodyprocURLEncoded sets tx.enforce_bodyproc_urlencoded. CRS default is 0.
	// +optional
	EnforceBodyprocURLEncoded *bool `json:"enforceBodyprocURLEncoded,omitempty"`

	// AllowMethodOverrideParameter sets tx.allow_method_override_parameter.
	// CRS default is 0.
	// +optional
	AllowMethodOverrideParameter *bool `json:"allowMethodOverrideParameter,omitempty"`

	// EnableDefaultCollections sets tx.enable_default_collections. Unset leaves
	// the CRS behavior, which does not initialize the collections.
	// +optional
	EnableDefaultCollections *bool `json:"enableDefaultCollections,omitempty"`

	// SkipResponseAnalysis sets tx.crs_skip_response_analysis. CRS default is 0,
	// so response bodies are inspected when response body access is on.
	// +optional
	SkipResponseAnalysis *bool `json:"skipResponseAnalysis,omitempty"`

	// AllowedNamespaces selects namespaces that may reference this CRS.
	// Same, the default, allows only this object's namespace. All allows every
	// namespace. Selector allows namespaces whose labels match selector.
	// The CRS object's own namespace is always allowed. A RuleSet in another
	// namespace may name this object only when this field permits that namespace.
	// +optional
	// +kubebuilder:default={from: Same}
	AllowedNamespaces AllowedNamespaces `json:"allowedNamespaces,omitempty"`
}

// AnomalyScores is tx.critical_anomaly_score and the three lower severities.
// CRS defaults are critical 5, error 4, warning 3, notice 2.
type AnomalyScores struct {
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100
	Critical *int32 `json:"critical,omitempty"`
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100
	Error *int32 `json:"error,omitempty"`
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100
	Warning *int32 `json:"warning,omitempty"`
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100
	Notice *int32 `json:"notice,omitempty"`
}

// ArgLimits is the optional argument caps from crs-setup.conf.example.
type ArgLimits struct {
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100000
	MaxNumArgs *int32 `json:"maxNumArgs,omitempty"`
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	ArgNameLength *int32 `json:"argNameLength,omitempty"`
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=1000000
	ArgLength *int32 `json:"argLength,omitempty"`
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100000000
	TotalArgLength *int32 `json:"totalArgLength,omitempty"`
}

// FileLimits is the optional upload caps from crs-setup.conf.example.
type FileLimits struct {
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=1073741824
	MaxFileSize *int32 `json:"maxFileSize,omitempty"`
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=1073741824
	CombinedFileSizes *int32 `json:"combinedFileSizes,omitempty"`
}

// +kubebuilder:object:root=true
type CRSList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []CRS `json:"items"`
}
