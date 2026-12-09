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
	"fmt"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// FromNamespaces is which other namespaces may reference the object.
// It follows Gateway API Listener allowedRoutes.namespaces.from.
// +kubebuilder:validation:Enum=All;Selector;Same
type FromNamespaces string

const (
	// NamespacesFromAll allows every namespace.
	NamespacesFromAll FromNamespaces = "All"
	// NamespacesFromSelector allows namespaces whose labels match the selector.
	NamespacesFromSelector FromNamespaces = "Selector"
	// NamespacesFromSame allows only the object's own namespace.
	NamespacesFromSame FromNamespaces = "Same"
)

// AllowedNamespaces selects the namespaces that may reference this object.
// The object's own namespace is always allowed. Other namespaces are allowed
// when From is All, or when From is Selector and the namespace labels match.
// Selector is required when From is Selector and must be omitted otherwise.
// An empty From means Same.
// +kubebuilder:validation:XValidation:rule="(self.from == 'Selector') == has(self.selector)",message="selector is required when from is Selector and must be unset otherwise"
type AllowedNamespaces struct {
	// From is Same, All, or Selector.
	// +optional
	// +kubebuilder:default=Same
	From FromNamespaces `json:"from,omitempty"`

	// Selector matches the referring namespace's labels.
	// It is required when From is Selector and forbidden otherwise.
	// kubernetes.io/metadata.name is set by the API server.
	// In a multi-tenant cluster, prefer a label the tenant cannot set.
	// +optional
	Selector *metav1.LabelSelector `json:"selector,omitempty"`
}

// Validate checks that selector is present only when From is Selector.
func (p AllowedNamespaces) Validate() error {
	from := p.From
	if from == "" {
		from = NamespacesFromSame
	}
	switch from {
	case NamespacesFromAll, NamespacesFromSame:
		if p.Selector != nil {
			return fmt.Errorf("allowedNamespaces.selector must be unset when from is %s", from)
		}
		return nil
	case NamespacesFromSelector:
		if p.Selector == nil {
			return fmt.Errorf("allowedNamespaces.selector is required when from is Selector")
		}
		if _, err := metav1.LabelSelectorAsSelector(p.Selector); err != nil {
			return fmt.Errorf("allowedNamespaces.selector: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("allowedNamespaces.from: unsupported value %q", from)
	}
}

// Permit is the only cross-namespace decision. The reconciler and POST /v1/score
// both call it, and the Kyverno score sample denies when that resolution fails.
// A reference is allowed when the namespaces are equal, From is All, or From is
// Selector and consumerLabels match. Same, and an empty From, allow only the
// object's own namespace. consumerLabels are the labels of consumerNamespace.
func Permit(policy AllowedNamespaces, consumerNamespace, targetNamespace string, consumerLabels map[string]string) (bool, error) {
	if err := policy.Validate(); err != nil {
		return false, err
	}
	if consumerNamespace != "" && consumerNamespace == targetNamespace {
		return true, nil
	}
	from := policy.From
	if from == "" {
		from = NamespacesFromSame
	}
	switch from {
	case NamespacesFromAll:
		return consumerNamespace != "" && targetNamespace != "", nil
	case NamespacesFromSame:
		return false, nil
	case NamespacesFromSelector:
		selector, err := metav1.LabelSelectorAsSelector(policy.Selector)
		if err != nil {
			return false, fmt.Errorf("allowedNamespaces.selector: %w", err)
		}
		return selector.Matches(labels.Set(consumerLabels)), nil
	default:
		return false, fmt.Errorf("allowedNamespaces.from: unsupported value %q", from)
	}
}
