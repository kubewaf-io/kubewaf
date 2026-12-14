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

// CrowdSecCollection is one CrowdSec hub collection plus the AppSec rule
// documents it compiles. Field names match CrowdSec v1.8.3
// (commit 8a7a177463d6e2a4505eed6e83a624c68319edd7).
// Collection keys follow collections/*.yaml and
// https://github.com/crowdsecurity/crowdsec-yaml-schemas/blob/main/collection_schema.yaml
// (name, description, author, tags, parsers, scenarios, postoverflows,
// collections, contexts, appsec-configs, appsec-rules, labels).
// Each appsec-rules item is an appsec-rules/*.yaml document
// (pkg/appsec/appsec_rules_collection.go AppsecCollectionConfig and
// pkg/appsec/appsec_rule.CustomRule), not the hub name string a collection
// file lists. The operator inlines the document so it can translate rules[]
// to SecLang. parsers, scenarios, postoverflows, collections, contexts, and
// appsec-configs are stored and are not installed as CrowdSec hub items.
// A RuleSet names this object. Another namespace may reference it when
// spec.allowedNamespaces permits that namespace.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:path=crowdseccollections,scope=Namespaced,shortName=csc,categories=waf;security
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Name",type=string,JSONPath=`.spec.name`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type CrowdSecCollection struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   CrowdSecCollectionSpec   `json:"spec"`
	Status CrowdSecCollectionStatus `json:"status,omitempty"`
}

// CrowdSecCollectionSpec is the collection document and its AppSec rules.
type CrowdSecCollectionSpec struct {
	// Name is the CrowdSec collection name, for example crowdsecurity/appsec-virtual-patching.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`

	// Description is the collection description.
	// +optional
	// +kubebuilder:validation:MaxLength=4096
	Description string `json:"description,omitempty"`

	// Author is the hub author.
	// +optional
	// +kubebuilder:validation:MaxLength=128
	Author string `json:"author,omitempty"`

	// Tags are the collection tags.
	// +optional
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=64
	Tags []string `json:"tags,omitempty"`

	// Parsers lists parser names, as collections/*.yaml does.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=253
	Parsers []string `json:"parsers,omitempty"`

	// Scenarios lists scenario names.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=253
	Scenarios []string `json:"scenarios,omitempty"`

	// Postoverflows lists postoverflow names.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=253
	Postoverflows []string `json:"postoverflows,omitempty"`

	// Collections lists nested collection names.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=253
	Collections []string `json:"collections,omitempty"`

	// Contexts lists context names.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=253
	Contexts []string `json:"contexts,omitempty"`

	// AppsecConfigs lists appsec-config names.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=253
	AppsecConfigs []string `json:"appsec-configs,omitempty"`

	// AppsecRules are inlined appsec-rules/*.yaml documents.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	AppsecRules []AppSecRule `json:"appsec-rules,omitempty"`

	// Labels is the collection label map. Values are strings.
	// +optional
	// +kubebuilder:validation:MaxProperties=32
	Labels map[string]string `json:"labels,omitempty"`

	// Order is the sort key inside a WAFPolicy. Lower runs first.
	// +optional
	// +kubebuilder:default=1000
	Order int32 `json:"order,omitempty"`

	// Placement selects which file the policy writes the translated rules into.
	// +optional
	// +kubebuilder:default=AfterCRS
	// +kubebuilder:validation:Enum=BeforeCRS;AfterCRS
	Placement seclangv1alpha1.Placement `json:"placement,omitempty"`

	// AllowedNamespaces selects namespaces that may reference this object.
	// Same, the default, allows only this object's namespace. All allows every
	// namespace. Selector allows namespaces whose labels match selector.
	// This object's own namespace is always allowed.
	// +optional
	// +kubebuilder:default={from: Same}
	AllowedNamespaces AllowedNamespaces `json:"allowedNamespaces,omitempty"`
}

// AppSecRule is one appsec-rules/*.yaml document.
// Fields match AppsecCollectionConfig in pkg/appsec/appsec_rules_collection.go
// and the rule file schema at
// https://github.com/crowdsecurity/crowdsec-yaml-schemas/blob/main/appsec_rules_schema.yaml.
type AppSecRule struct {
	// Name is the AppSec rule name, for example crowdsecurity/vpatch-CVE-2017-9841.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`

	// Description is copied into the SecLang msg of translated rules.
	// +optional
	// +kubebuilder:validation:MaxLength=4096
	Description string `json:"description,omitempty"`

	// Format is the optional rule format version. CrowdSec requires it to be at least 1.
	// +optional
	// +kubebuilder:validation:Minimum=1
	Format *int32 `json:"format,omitempty"`

	// Debug is the AppSec rule debug flag.
	// +optional
	Debug bool `json:"debug,omitempty"`

	// Type is the optional rule type string from the loader.
	// +optional
	// +kubebuilder:validation:MaxLength=64
	Type string `json:"type,omitempty"`

	// Severity is applied to every rules[] item before translation, as loadCustomRules does.
	// Empty leaves the translator default (emergency).
	// +optional
	// +kubebuilder:validation:Enum=emergency;alert;critical;error;warning;notice;info;debug;0;1;2;3;4;5;6;7
	Severity string `json:"severity,omitempty"`

	// Rules are the YAML conditions translated to SecLang.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	Rules []AppSecRuleItem `json:"rules,omitempty"`

	// SecLangRules are inline SecLang directives (seclang_rules).
	// +optional
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MaxLength=8192
	SecLangRules []string `json:"seclang_rules,omitempty"`

	// SecLangFilesRules names SecLang files in the CrowdSec data directory
	// (seclang_files_rules). This operator does not load that directory.
	// A non-empty list fails translation.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=512
	SecLangFilesRules []string `json:"seclang_files_rules,omitempty"`

	// Labels are the AppSec rule labels.
	// +optional
	Labels *AppSecLabels `json:"labels,omitempty"`

	// Data lists external files. source_url is not fetched.
	// +optional
	// +kubebuilder:validation:MaxItems=32
	Data []AppSecData `json:"data,omitempty"`
}

// AppSecRuleItem is one rules[] entry: a leaf, an and-list, an or-list, or a mix.
// Nested and/or use the same fields. The CRD schema stores nested and/or as
// objects because Kubernetes structural schemas cannot name this type inside itself.
// The translator still reads zones, variables, transform, match, and, and or at every level.
// Enum values are the zones, transforms, match types, and body types
// pkg/appsec/appsec_rule.Convert accepts, plus ARGS_POST, REQUEST_COOKIES_NAMES,
// and htmlEntitydecode from the published rule schema.
type AppSecRuleItem struct {
	// Name is CustomRule.name. The v1.8.3 translator does not treat it as a variable shorthand.
	// +optional
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name,omitempty"`

	// Severity overrides this item when the parent AppSec rule severity is empty.
	// The parent severity replaces it, matching loadCustomRules.
	// +optional
	// +kubebuilder:validation:Enum=emergency;alert;critical;error;warning;notice;info;debug;0;1;2;3;4;5;6;7
	Severity string `json:"severity,omitempty"`

	// Zones are the request parts to inspect.
	// +optional
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:Enum=ARGS;ARGS_NAMES;BODY_ARGS;BODY_ARGS_NAMES;ARGS_POST;COOKIES;COOKIES_NAMES;REQUEST_COOKIES_NAMES;FILES;FILES_NAMES;FILES_TOTAL_SIZE;HEADERS_NAMES;HEADERS;METHOD;PROTOCOL;URI;URI_FULL;RAW_BODY;FILENAMES
	Zones []string `json:"zones,omitempty"`

	// Variables restrict the match to named keys inside the zones.
	// +optional
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=256
	Variables []string `json:"variables,omitempty"`

	// Transform is applied before the match. count is the & variable prefix.
	// +optional
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:Enum=lowercase;uppercase;length;trim;trim_left;trim_right;htmlentitydecode;html_entity_decode;htmlEntitydecode;js_decode;css_decode;urldecode;hexdecode;cmdline;b64decode;b64decode_lenient;b64encode;normalize_path;normalizepath;normalize_path_win;normalizepathwin;remove_whitespaces;compress_whitespaces;remove_nulls;replace_nulls;remove_comments;replace_comments;count
	Transform []string `json:"transform,omitempty"`

	// Match is the comparison. libinjectionSQL and libinjectionXSS may omit value.
	// +optional
	Match *AppSecMatch `json:"match,omitempty"`

	// BodyType selects ctl:requestBodyProcessor.
	// +optional
	// +kubebuilder:validation:Enum=json;xml;multipart;urlencoded
	BodyType string `json:"body_type,omitempty"`

	// And requires every child to match. Stored schemaless so the same item shape can nest.
	// +optional
	// +kubebuilder:validation:Schemaless
	// +kubebuilder:pruning:PreserveUnknownFields
	And []AppSecRuleItem `json:"and,omitempty"`

	// Or requires one child to match. Stored schemaless so the same item shape can nest.
	// +optional
	// +kubebuilder:validation:Schemaless
	// +kubebuilder:pruning:PreserveUnknownFields
	Or []AppSecRuleItem `json:"or,omitempty"`
}

// AppSecMatch is match.type, match.value, and match.not.
type AppSecMatch struct {
	// Type is the comparison.
	// +kubebuilder:validation:Enum=regex;equals;startsWith;endsWith;contains;libinjectionSQL;libinjectionXSS;gt;lt;gte;lte;eq;fromFile
	Type string `json:"type"`

	// Value is the comparison operand. Numeric comparisons are decimal strings,
	// matching appsec_rule.Match.Value.
	// +optional
	// +kubebuilder:validation:MaxLength=4096
	Value string `json:"value,omitempty"`

	// Not negates the comparison.
	// +optional
	Not bool `json:"not,omitempty"`
}

// AppSecLabels is the labels map on an AppSec rule.
// references is a list. A single hub string is written as one item.
type AppSecLabels struct {
	// +optional
	// +kubebuilder:validation:MaxLength=128
	Type string `json:"type,omitempty"`
	// +optional
	// +kubebuilder:validation:MaxLength=128
	Service string `json:"service,omitempty"`
	// +optional
	// +kubebuilder:validation:MaxLength=256
	Behavior string `json:"behavior,omitempty"`
	// +optional
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=5
	Confidence *int32 `json:"confidence,omitempty"`
	// +optional
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=1
	Spoofable *int32 `json:"spoofable,omitempty"`
	// +optional
	// +kubebuilder:validation:MaxLength=512
	Label string `json:"label,omitempty"`
	// +optional
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:MaxLength=128
	Classification []string `json:"classification,omitempty"`
	// +optional
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:MaxLength=512
	References []string `json:"references,omitempty"`
}

// AppSecData is one data file entry. Fields match enrichment.DataProvider.
// source_url is not downloaded.
type AppSecData struct {
	// SourceURL is where cscli would fetch the file.
	// +optional
	// +kubebuilder:validation:MaxLength=2048
	SourceURL string `json:"source_url,omitempty"`

	// DestFile is the data-directory filename (yaml dest_file).
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	DestFile string `json:"dest_file"`

	// Type is how CrowdSec reads the file.
	// +optional
	// +kubebuilder:validation:Enum=modsec;regex;string;bots
	Type string `json:"type,omitempty"`

	// Cache is the regexp cache flag.
	// +optional
	Cache *bool `json:"cache,omitempty"`

	// Strategy is the cache strategy.
	// +optional
	// +kubebuilder:validation:MaxLength=64
	Strategy string `json:"strategy,omitempty"`

	// Size is the cache size.
	// +optional
	// +kubebuilder:validation:Minimum=0
	Size *int32 `json:"size,omitempty"`

	// TTL is a Go duration string, for example 1h.
	// +optional
	// +kubebuilder:validation:MaxLength=32
	TTL string `json:"ttl,omitempty"`
}

// CrowdSecCollectionStatus is the translated SecLang and Ready.
type CrowdSecCollectionStatus struct {
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// SecLang is the translated directive text.
	// +optional
	SecLang string `json:"secLang,omitempty"`
	// RuleIDs are the SecLang ids from the translation. Values can exceed 2^31-1.
	// +optional
	// +listType=set
	RuleIDs []int64 `json:"ruleIDs,omitempty"`
}

// +kubebuilder:object:root=true
type CrowdSecCollectionList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []CrowdSecCollection `json:"items"`
}
