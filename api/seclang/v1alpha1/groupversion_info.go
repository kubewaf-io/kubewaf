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

// Package v1alpha1 contains the SecLang API.
// +kubebuilder:object:generate=true
// +groupName=seclang.kubewaf.io
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var (
	// GroupVersion is the group version for these objects.
	GroupVersion = schema.GroupVersion{Group: "seclang.kubewaf.io", Version: "v1alpha1"}

	// SchemeBuilder adds Go types to GroupVersion.
	SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)

	// AddToScheme adds the types in this group-version to the given scheme.
	AddToScheme = SchemeBuilder.AddToScheme
)

func addKnownTypes(scheme *runtime.Scheme) error {
	scheme.AddKnownTypes(GroupVersion,
		&SecRule{},
		&SecRuleList{},
		&SecAction{},
		&SecActionList{},
		&Include{},
		&IncludeList{},
		&SecPolicy{},
		&SecPolicyList{},
		&RuleSet{},
		&RuleSetList{},
		&ClusterRuleSet{},
		&ClusterRuleSetList{},
		&CRS{},
		&CRSList{},
		&Exclusion{},
		&ExclusionList{},
	)
	metav1.AddToGroupVersion(scheme, GroupVersion)
	return nil
}
