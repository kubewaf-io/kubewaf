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

package webhook

import (
	"context"
	"errors"
	"fmt"
	"strings"

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	"github.com/kubewaf-io/kubewaf/internal/compile"
	"github.com/kubewaf-io/kubewaf/internal/crowdsec"
	"github.com/kubewaf-io/kubewaf/internal/resolve"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

// SetupV1Alpha1 registers Coraza parse webhooks for the v1alpha1 SecLang types.
func SetupV1Alpha1(mgr ctrl.Manager) error {
	if err := ctrl.NewWebhookManagedBy(mgr, &seclangv1alpha1.SecRule{}).
		WithValidator(&SecRuleV1Alpha1{}).Complete(); err != nil {
		return err
	}
	if err := ctrl.NewWebhookManagedBy(mgr, &seclangv1alpha1.SecAction{}).
		WithValidator(&SecActionV1Alpha1{}).Complete(); err != nil {
		return err
	}
	if err := ctrl.NewWebhookManagedBy(mgr, &wafv1alpha1.Include{}).
		WithValidator(&IncludeV1Alpha1{Client: mgr.GetClient()}).Complete(); err != nil {
		return err
	}
	if err := ctrl.NewWebhookManagedBy(mgr, &wafv1alpha1.Exclusion{}).
		WithValidator(&ExclusionV1Alpha1{}).Complete(); err != nil {
		return err
	}
	if err := ctrl.NewWebhookManagedBy(mgr, &wafv1alpha1.CRS{}).
		WithValidator(&CRSV1Alpha1{}).Complete(); err != nil {
		return err
	}
	if err := ctrl.NewWebhookManagedBy(mgr, &wafv1alpha1.CrowdSecCollection{}).
		WithValidator(&CrowdSecCollectionV1Alpha1{}).Complete(); err != nil {
		return err
	}
	return ctrl.NewWebhookManagedBy(mgr, &wafv1alpha1.WAFPolicy{}).
		WithValidator(&WAFPolicyV1Alpha1{Client: mgr.GetClient()}).Complete()
}

// +kubebuilder:webhook:path=/validate-seclang-kubewaf-io-v1alpha1-secrule,mutating=false,failurePolicy=fail,sideEffects=None,groups=seclang.kubewaf.io,resources=secrules,verbs=create;update,versions=v1alpha1,name=v1a1secrule.kubewaf.io,admissionReviewVersions=v1

type SecRuleV1Alpha1 struct{}

var _ admission.Validator[*seclangv1alpha1.SecRule] = &SecRuleV1Alpha1{}

func (v *SecRuleV1Alpha1) ValidateCreate(_ context.Context, obj *seclangv1alpha1.SecRule) (admission.Warnings, error) {
	return nil, admitRule(obj)
}
func (v *SecRuleV1Alpha1) ValidateUpdate(_ context.Context, _, obj *seclangv1alpha1.SecRule) (admission.Warnings, error) {
	return nil, admitRule(obj)
}
func (v *SecRuleV1Alpha1) ValidateDelete(_ context.Context, _ *seclangv1alpha1.SecRule) (admission.Warnings, error) {
	return nil, nil
}

func admitRule(rule *seclangv1alpha1.SecRule) error {
	text, err := compile.EmitRule(rule)
	if err != nil {
		return invalid("SecRule", rule.Name, field.NewPath("spec"), err)
	}
	if err := compile.Parse(text); err != nil {
		return invalid("SecRule", rule.Name, field.NewPath("spec"), err)
	}
	return nil
}

// +kubebuilder:webhook:path=/validate-seclang-kubewaf-io-v1alpha1-secaction,mutating=false,failurePolicy=fail,sideEffects=None,groups=seclang.kubewaf.io,resources=secactions,verbs=create;update,versions=v1alpha1,name=v1a1secaction.kubewaf.io,admissionReviewVersions=v1

type SecActionV1Alpha1 struct{}

var _ admission.Validator[*seclangv1alpha1.SecAction] = &SecActionV1Alpha1{}

func (v *SecActionV1Alpha1) ValidateCreate(_ context.Context, obj *seclangv1alpha1.SecAction) (admission.Warnings, error) {
	return nil, admitAction(obj)
}
func (v *SecActionV1Alpha1) ValidateUpdate(_ context.Context, _, obj *seclangv1alpha1.SecAction) (admission.Warnings, error) {
	return nil, admitAction(obj)
}
func (v *SecActionV1Alpha1) ValidateDelete(_ context.Context, _ *seclangv1alpha1.SecAction) (admission.Warnings, error) {
	return nil, nil
}

func admitAction(action *seclangv1alpha1.SecAction) error {
	text, err := compile.EmitAction(action)
	if err != nil {
		return invalid("SecAction", action.Name, field.NewPath("spec"), err)
	}
	if err := compile.Parse(text); err != nil {
		return invalid("SecAction", action.Name, field.NewPath("spec"), err)
	}
	return nil
}

// +kubebuilder:webhook:path=/validate-waf-kubewaf-io-v1alpha1-include,mutating=false,failurePolicy=fail,sideEffects=None,groups=waf.kubewaf.io,resources=includes,verbs=create;update,versions=v1alpha1,name=v1a1include.kubewaf.io,admissionReviewVersions=v1

type IncludeV1Alpha1 struct {
	Client client.Client
}

var _ admission.Validator[*wafv1alpha1.Include] = &IncludeV1Alpha1{}

func (v *IncludeV1Alpha1) ValidateCreate(ctx context.Context, obj *wafv1alpha1.Include) (admission.Warnings, error) {
	return nil, admitInclude(ctx, v.Client, obj)
}
func (v *IncludeV1Alpha1) ValidateUpdate(ctx context.Context, _, obj *wafv1alpha1.Include) (admission.Warnings, error) {
	return nil, admitInclude(ctx, v.Client, obj)
}
func (v *IncludeV1Alpha1) ValidateDelete(_ context.Context, _ *wafv1alpha1.Include) (admission.Warnings, error) {
	return nil, nil
}

func admitInclude(ctx context.Context, c client.Client, inc *wafv1alpha1.Include) error {
	text, err := compile.EmitInclude(inc)
	if err != nil {
		return invalid("Include", inc.Name, field.NewPath("spec"), err)
	}
	if err := compile.Parse(text); err != nil {
		return invalid("Include", inc.Name, field.NewPath("spec"), err)
	}
	if inc.Spec.ConfigMapRef == nil || c == nil {
		return nil
	}
	cm := &corev1.ConfigMap{}
	err = c.Get(ctx, types.NamespacedName{Namespace: inc.Namespace, Name: inc.Spec.ConfigMapRef.Name}, cm)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return invalid("Include", inc.Name, field.NewPath("spec").Child("configMapRef"), err)
	}
	body, ok := cm.Data[inc.Spec.ConfigMapRef.Key]
	if !ok {
		return nil
	}
	if err := compile.CheckBundle(compile.Bundle{After: body}); err != nil {
		return invalid("Include", inc.Name, field.NewPath("spec").Child("configMapRef"), err)
	}
	return nil
}

// +kubebuilder:webhook:path=/validate-waf-kubewaf-io-v1alpha1-exclusion,mutating=false,failurePolicy=fail,sideEffects=None,groups=waf.kubewaf.io,resources=exclusions,verbs=create;update,versions=v1alpha1,name=v1a1exclusion.kubewaf.io,admissionReviewVersions=v1

type ExclusionV1Alpha1 struct{}

var _ admission.Validator[*wafv1alpha1.Exclusion] = &ExclusionV1Alpha1{}

func (v *ExclusionV1Alpha1) ValidateCreate(_ context.Context, obj *wafv1alpha1.Exclusion) (admission.Warnings, error) {
	return nil, admitExclusion(obj)
}
func (v *ExclusionV1Alpha1) ValidateUpdate(_ context.Context, _, obj *wafv1alpha1.Exclusion) (admission.Warnings, error) {
	return nil, admitExclusion(obj)
}
func (v *ExclusionV1Alpha1) ValidateDelete(_ context.Context, _ *wafv1alpha1.Exclusion) (admission.Warnings, error) {
	return nil, nil
}

// +kubebuilder:webhook:path=/validate-waf-kubewaf-io-v1alpha1-crs,mutating=false,failurePolicy=fail,sideEffects=None,groups=waf.kubewaf.io,resources=crs,verbs=create;update,versions=v1alpha1,name=v1a1crs.kubewaf.io,admissionReviewVersions=v1

type CRSV1Alpha1 struct{}

var _ admission.Validator[*wafv1alpha1.CRS] = &CRSV1Alpha1{}

func (v *CRSV1Alpha1) ValidateCreate(_ context.Context, obj *wafv1alpha1.CRS) (admission.Warnings, error) {
	return nil, admitCRS(obj)
}
func (v *CRSV1Alpha1) ValidateUpdate(_ context.Context, _, obj *wafv1alpha1.CRS) (admission.Warnings, error) {
	return nil, admitCRS(obj)
}
func (v *CRSV1Alpha1) ValidateDelete(_ context.Context, _ *wafv1alpha1.CRS) (admission.Warnings, error) {
	return nil, nil
}

// +kubebuilder:webhook:path=/validate-waf-kubewaf-io-v1alpha1-crowdseccollection,mutating=false,failurePolicy=fail,sideEffects=None,groups=waf.kubewaf.io,resources=crowdseccollections,verbs=create;update,versions=v1alpha1,name=v1a1crowdseccollection.kubewaf.io,admissionReviewVersions=v1

type CrowdSecCollectionV1Alpha1 struct{}

var _ admission.Validator[*wafv1alpha1.CrowdSecCollection] = &CrowdSecCollectionV1Alpha1{}

func (v *CrowdSecCollectionV1Alpha1) ValidateCreate(_ context.Context, obj *wafv1alpha1.CrowdSecCollection) (admission.Warnings, error) {
	return nil, admitCrowdSec(obj)
}
func (v *CrowdSecCollectionV1Alpha1) ValidateUpdate(_ context.Context, _, obj *wafv1alpha1.CrowdSecCollection) (admission.Warnings, error) {
	return nil, admitCrowdSec(obj)
}
func (v *CrowdSecCollectionV1Alpha1) ValidateDelete(_ context.Context, _ *wafv1alpha1.CrowdSecCollection) (admission.Warnings, error) {
	return nil, nil
}

func admitCrowdSec(obj *wafv1alpha1.CrowdSecCollection) error {
	text, _, err := crowdsec.Translate(obj.Spec)
	if err != nil {
		return invalidGroup("waf.kubewaf.io", "CrowdSecCollection", obj.Name, field.NewPath("spec"), err)
	}
	if strings.TrimSpace(text) == "" {
		return nil
	}
	if err := compile.Parse(text); err != nil {
		return invalidGroup("waf.kubewaf.io", "CrowdSecCollection", obj.Name, field.NewPath("spec"), err)
	}
	if err := compile.CheckBundle(compile.Bundle{After: text}); err != nil {
		return invalidGroup("waf.kubewaf.io", "CrowdSecCollection", obj.Name, field.NewPath("spec"), err)
	}
	return nil
}

func admitCRS(obj *wafv1alpha1.CRS) error {
	if err := compile.ValidateCRSSpec(&obj.Spec); err != nil {
		return invalid("CRS", obj.Name, field.NewPath("spec"), err)
	}
	return nil
}

func admitExclusion(obj *wafv1alpha1.Exclusion) error {
	if err := compile.ValidateExclusion(obj); err != nil {
		return invalid("Exclusion", obj.Name, field.NewPath("spec"), fmt.Errorf("%w; removals belong on an Exclusion, not on CRS removeIds", err))
	}
	return nil
}

// +kubebuilder:webhook:path=/validate-waf-kubewaf-io-v1alpha1-wafpolicy,mutating=false,failurePolicy=fail,sideEffects=None,groups=waf.kubewaf.io,resources=wafpolicies,verbs=create;update,versions=v1alpha1,name=v1a1wafpolicy.kubewaf.io,admissionReviewVersions=v1

type WAFPolicyV1Alpha1 struct {
	Client client.Client
}

var _ admission.Validator[*wafv1alpha1.WAFPolicy] = &WAFPolicyV1Alpha1{}

func (v *WAFPolicyV1Alpha1) ValidateCreate(ctx context.Context, obj *wafv1alpha1.WAFPolicy) (admission.Warnings, error) {
	return nil, v.admit(ctx, obj)
}
func (v *WAFPolicyV1Alpha1) ValidateUpdate(ctx context.Context, _, obj *wafv1alpha1.WAFPolicy) (admission.Warnings, error) {
	return nil, v.admit(ctx, obj)
}
func (v *WAFPolicyV1Alpha1) ValidateDelete(_ context.Context, _ *wafv1alpha1.WAFPolicy) (admission.Warnings, error) {
	return nil, nil
}

func (v *WAFPolicyV1Alpha1) admit(ctx context.Context, obj *wafv1alpha1.WAFPolicy) error {
	if err := compile.ValidateWAFPolicySpec(&obj.Spec); err != nil {
		return invalidGroup("waf.kubewaf.io", "WAFPolicy", obj.Name, field.NewPath("spec"), err)
	}
	return v.admitRuleSetRefs(ctx, obj)
}

func (v *WAFPolicyV1Alpha1) admitRuleSetRefs(ctx context.Context, obj *wafv1alpha1.WAFPolicy) error {
	if v.Client == nil || len(obj.Spec.RuleSetRefs) == 0 {
		return nil
	}
	// Cross-namespace ruleSetRefs are not resolved here. allowedNamespaces is a
	// status check (RulesResolved=False/RefNotPermitted), same as Gateway API
	// allowedRoutes. Rejecting at admission would block a WAFPolicy applied
	// before the RuleSet or the namespace label exists, and reading the target
	// would show whether that RuleSet exists. CEL still checks the ref shape.
	local := make([]wafv1alpha1.ObjectRef, 0, len(obj.Spec.RuleSetRefs))
	for _, ref := range obj.Spec.RuleSetRefs {
		if ref.Namespace != "" && ref.Namespace != obj.Namespace {
			continue
		}
		local = append(local, ref)
	}
	if len(local) == 0 {
		return nil
	}
	exp, err := resolve.New(v.Client).Expand(ctx, resolve.Referrer{
		Group: "waf.kubewaf.io", Kind: "WAFPolicy", Namespace: obj.Namespace, Name: obj.Name,
	}, local)
	if err == nil {
		if _, crsErr := resolve.SelectCRS(obj.Namespace, exp.CRS); crsErr != nil {
			return invalidValue("waf.kubewaf.io", "WAFPolicy", obj.Name, field.NewPath("spec").Child("crs"), resolve.ReasonCRSConflict, crsErr)
		}
		return nil
	}
	var re *resolve.Error
	if !errors.As(err, &re) {
		return invalidGroup("waf.kubewaf.io", "WAFPolicy", obj.Name, field.NewPath("spec").Child("ruleSetRefs"), err)
	}
	// NotReady, SelectorEmpty, and same-namespace NotFound are controller
	// conditions. Admission allows them so a RuleSet can be in the same apply
	// as the WAFPolicy. Flux server-side dry-runs every object before it
	// stores any of them, and a missing same-namespace RuleSet is NotFound
	// during that dry-run. Rejecting it wedges the whole Kustomization,
	// including the RuleSet. Nested SecRule, SecAction, Include, CRS,
	// Exclusion, CrowdSecCollection, and RuleSet names in this namespace are
	// the same condition. The controller sets RulesResolved and requeues the
	// policy when the object appears. Duplicate ids, cycles, and a CRS tie
	// are still rejected.
	// A cross-namespace NotFound stays a denial, with the same admission error
	// as RefNotPermitted. Success for one and an error for the other would
	// show whether that object exists.
	path := field.NewPath("spec").Child("ruleSetRefs")
	if re.Reason == resolve.ReasonNotReady || re.Reason == resolve.ReasonSelectorEmpty || sameNamespaceNotFound(obj.Namespace, re) {
		return nil
	}
	if hidden, ok := crossNamespaceNotFound(obj.Namespace, re); ok {
		return invalidValue("waf.kubewaf.io", "WAFPolicy", obj.Name, path, resolve.ReasonRefNotPermitted, hidden)
	}
	return invalidValue("waf.kubewaf.io", "WAFPolicy", obj.Name, path, re.Reason, err)
}

func sameNamespaceNotFound(policyNamespace string, re *resolve.Error) bool {
	return re.Reason == resolve.ReasonNotFound && policyNamespace != "" && re.Namespace == policyNamespace
}

func crossNamespaceNotFound(policyNamespace string, re *resolve.Error) (error, bool) {
	if re.Reason != resolve.ReasonNotFound || re.Kind == "" || re.Namespace == "" || re.Namespace == policyNamespace {
		return nil, false
	}
	from := re.FromNamespace
	if from == "" {
		from = policyNamespace
	}
	return fmt.Errorf("%s %s/%s is not permitted from namespace %s", re.Kind, re.Namespace, re.Name, from), true
}

func invalid(kind, name string, path *field.Path, err error) error {
	return invalidGroup("seclang.kubewaf.io", kind, name, path, err)
}

func invalidGroup(group, kind, name string, path *field.Path, err error) error {
	return invalidValue(group, kind, name, path, "", err)
}

func invalidValue(group, kind, name string, path *field.Path, value any, err error) error {
	return apierrors.NewInvalid(
		schema.GroupKind{Group: group, Kind: kind},
		name,
		field.ErrorList{field.Invalid(path, value, err.Error())},
	)
}
