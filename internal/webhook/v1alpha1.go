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
	"github.com/kubewaf-io/kubewaf/internal/resolve"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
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
	if err := ctrl.NewWebhookManagedBy(mgr, &seclangv1alpha1.Include{}).
		WithValidator(&IncludeV1Alpha1{}).Complete(); err != nil {
		return err
	}
	if err := ctrl.NewWebhookManagedBy(mgr, &seclangv1alpha1.SecPolicy{}).
		WithValidator(&SecPolicyV1Alpha1{}).Complete(); err != nil {
		return err
	}
	if err := ctrl.NewWebhookManagedBy(mgr, &seclangv1alpha1.Exclusion{}).
		WithValidator(&ExclusionV1Alpha1{}).Complete(); err != nil {
		return err
	}
	if err := ctrl.NewWebhookManagedBy(mgr, &seclangv1alpha1.CRS{}).
		WithValidator(&CRSV1Alpha1{}).Complete(); err != nil {
		return err
	}
	return ctrl.NewWebhookManagedBy(mgr, &wafv1alpha1.Protection{}).
		WithValidator(&ProtectionV1Alpha1{Client: mgr.GetClient()}).Complete()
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

// +kubebuilder:webhook:path=/validate-seclang-kubewaf-io-v1alpha1-include,mutating=false,failurePolicy=fail,sideEffects=None,groups=seclang.kubewaf.io,resources=includes,verbs=create;update,versions=v1alpha1,name=v1a1include.kubewaf.io,admissionReviewVersions=v1

type IncludeV1Alpha1 struct{}

var _ admission.Validator[*seclangv1alpha1.Include] = &IncludeV1Alpha1{}

func (v *IncludeV1Alpha1) ValidateCreate(_ context.Context, obj *seclangv1alpha1.Include) (admission.Warnings, error) {
	return nil, admitInclude(obj)
}
func (v *IncludeV1Alpha1) ValidateUpdate(_ context.Context, _, obj *seclangv1alpha1.Include) (admission.Warnings, error) {
	return nil, admitInclude(obj)
}
func (v *IncludeV1Alpha1) ValidateDelete(_ context.Context, _ *seclangv1alpha1.Include) (admission.Warnings, error) {
	return nil, nil
}

func admitInclude(inc *seclangv1alpha1.Include) error {
	text, err := compile.EmitInclude(inc)
	if err != nil {
		return invalid("Include", inc.Name, field.NewPath("spec"), err)
	}
	if err := compile.Parse(text); err != nil {
		return invalid("Include", inc.Name, field.NewPath("spec"), err)
	}
	return nil
}

// +kubebuilder:webhook:path=/validate-seclang-kubewaf-io-v1alpha1-secpolicy,mutating=false,failurePolicy=fail,sideEffects=None,groups=seclang.kubewaf.io,resources=secpolicies,verbs=create;update,versions=v1alpha1,name=v1a1secpolicy.kubewaf.io,admissionReviewVersions=v1

type SecPolicyV1Alpha1 struct{}

var _ admission.Validator[*seclangv1alpha1.SecPolicy] = &SecPolicyV1Alpha1{}

func (v *SecPolicyV1Alpha1) ValidateCreate(_ context.Context, obj *seclangv1alpha1.SecPolicy) (admission.Warnings, error) {
	return nil, admitPolicy(obj)
}
func (v *SecPolicyV1Alpha1) ValidateUpdate(_ context.Context, _, obj *seclangv1alpha1.SecPolicy) (admission.Warnings, error) {
	return nil, admitPolicy(obj)
}
func (v *SecPolicyV1Alpha1) ValidateDelete(_ context.Context, _ *seclangv1alpha1.SecPolicy) (admission.Warnings, error) {
	return nil, nil
}

func admitPolicy(policy *seclangv1alpha1.SecPolicy) error {
	for i, d := range policy.Spec.DefaultActions {
		// SecDefaultAction does not reject unknown actions. A synthetic SecAction does.
		line := fmt.Sprintf("SecAction \"id:1,phase:%d,%s\"", d.Phase, d.Actions)
		if err := compile.Parse(line); err != nil {
			return invalid("SecPolicy", policy.Name, field.NewPath("spec").Child("defaultActions").Index(i), err)
		}
	}
	return admitPostDirectives("seclang.kubewaf.io", "SecPolicy", policy.Name, policy.Spec.PostDirectives)
}

// +kubebuilder:webhook:path=/validate-seclang-kubewaf-io-v1alpha1-exclusion,mutating=false,failurePolicy=fail,sideEffects=None,groups=seclang.kubewaf.io,resources=exclusions,verbs=create;update,versions=v1alpha1,name=v1a1exclusion.kubewaf.io,admissionReviewVersions=v1

type ExclusionV1Alpha1 struct{}

var _ admission.Validator[*seclangv1alpha1.Exclusion] = &ExclusionV1Alpha1{}

func (v *ExclusionV1Alpha1) ValidateCreate(_ context.Context, obj *seclangv1alpha1.Exclusion) (admission.Warnings, error) {
	return nil, admitExclusion(obj)
}
func (v *ExclusionV1Alpha1) ValidateUpdate(_ context.Context, _, obj *seclangv1alpha1.Exclusion) (admission.Warnings, error) {
	return nil, admitExclusion(obj)
}
func (v *ExclusionV1Alpha1) ValidateDelete(_ context.Context, _ *seclangv1alpha1.Exclusion) (admission.Warnings, error) {
	return nil, nil
}

// +kubebuilder:webhook:path=/validate-seclang-kubewaf-io-v1alpha1-crs,mutating=false,failurePolicy=fail,sideEffects=None,groups=seclang.kubewaf.io,resources=crs,verbs=create;update,versions=v1alpha1,name=v1a1crs.kubewaf.io,admissionReviewVersions=v1

type CRSV1Alpha1 struct{}

var _ admission.Validator[*seclangv1alpha1.CRS] = &CRSV1Alpha1{}

func (v *CRSV1Alpha1) ValidateCreate(_ context.Context, obj *seclangv1alpha1.CRS) (admission.Warnings, error) {
	return nil, admitCRS(obj)
}
func (v *CRSV1Alpha1) ValidateUpdate(_ context.Context, _, obj *seclangv1alpha1.CRS) (admission.Warnings, error) {
	return nil, admitCRS(obj)
}
func (v *CRSV1Alpha1) ValidateDelete(_ context.Context, _ *seclangv1alpha1.CRS) (admission.Warnings, error) {
	return nil, nil
}

func admitCRS(obj *seclangv1alpha1.CRS) error {
	if err := compile.ValidateCRSSpec(&obj.Spec); err != nil {
		return invalid("CRS", obj.Name, field.NewPath("spec"), err)
	}
	return nil
}

func admitExclusion(obj *seclangv1alpha1.Exclusion) error {
	if err := compile.ValidateExclusion(obj); err != nil {
		return invalid("Exclusion", obj.Name, field.NewPath("spec"), fmt.Errorf("%w; removals belong on an Exclusion, not on CRS removeIds", err))
	}
	return nil
}

// +kubebuilder:webhook:path=/validate-waf-kubewaf-io-v1alpha1-protection,mutating=false,failurePolicy=fail,sideEffects=None,groups=waf.kubewaf.io,resources=protections,verbs=create;update,versions=v1alpha1,name=v1a1protection.kubewaf.io,admissionReviewVersions=v1

type ProtectionV1Alpha1 struct {
	Client client.Client
}

var _ admission.Validator[*wafv1alpha1.Protection] = &ProtectionV1Alpha1{}

func (v *ProtectionV1Alpha1) ValidateCreate(ctx context.Context, obj *wafv1alpha1.Protection) (admission.Warnings, error) {
	return nil, v.admit(ctx, obj)
}
func (v *ProtectionV1Alpha1) ValidateUpdate(ctx context.Context, _, obj *wafv1alpha1.Protection) (admission.Warnings, error) {
	return nil, v.admit(ctx, obj)
}
func (v *ProtectionV1Alpha1) ValidateDelete(_ context.Context, _ *wafv1alpha1.Protection) (admission.Warnings, error) {
	return nil, nil
}

func (v *ProtectionV1Alpha1) admit(ctx context.Context, obj *wafv1alpha1.Protection) error {
	if err := admitProtection(obj); err != nil {
		return err
	}
	return v.admitRuleSetRefs(ctx, obj)
}

func (v *ProtectionV1Alpha1) admitRuleSetRefs(ctx context.Context, obj *wafv1alpha1.Protection) error {
	if v.Client == nil || len(obj.Spec.RuleSetRefs) == 0 {
		return nil
	}
	exp, err := resolve.New(v.Client).Expand(ctx, resolve.Referrer{
		Group: "waf.kubewaf.io", Kind: "Protection", Namespace: obj.Namespace, Name: obj.Name,
	}, obj.Spec.RuleSetRefs)
	if err == nil {
		if _, crsErr := resolve.SelectCRS(obj.Namespace, obj.Spec.CRS, exp.CRS); crsErr != nil {
			return invalidValue("waf.kubewaf.io", "Protection", obj.Name, field.NewPath("spec").Child("crs"), resolve.ReasonCRSConflict, crsErr)
		}
		return nil
	}
	var re *resolve.Error
	if !errors.As(err, &re) {
		return invalidGroup("waf.kubewaf.io", "Protection", obj.Name, field.NewPath("spec").Child("ruleSetRefs"), err)
	}
	// NotReady is a controller condition. Admission still allows the object so
	// a RuleSet can be applied in the same batch as the Protection.
	if re.Reason == resolve.ReasonNotReady || re.Reason == resolve.ReasonSelectorEmpty {
		return nil
	}
	return invalidValue("waf.kubewaf.io", "Protection", obj.Name, field.NewPath("spec").Child("ruleSetRefs"), re.Reason, err)
}

func admitProtection(obj *wafv1alpha1.Protection) error {
	if err := compile.ValidateCRSSpec(obj.Spec.CRS); err != nil {
		return invalidGroup("waf.kubewaf.io", "Protection", obj.Name, field.NewPath("spec").Child("crs"), err)
	}
	if err := admitPostDirectives("waf.kubewaf.io", "Protection", obj.Name, obj.Spec.PostDirectives); err != nil {
		return err
	}
	lines, err := compile.ProtectionLines(obj.Spec)
	if err != nil {
		return invalidGroup("waf.kubewaf.io", "Protection", obj.Name, field.NewPath("spec"), err)
	}
	if len(lines) == 0 {
		return nil
	}
	if err := compile.Parse(lines[0]); err != nil {
		return invalidGroup("waf.kubewaf.io", "Protection", obj.Name, field.NewPath("spec").Child("crs"), err)
	}
	return nil
}

func admitPostDirectives(group, kind, name string, lines []string) error {
	path := field.NewPath("spec").Child("postDirectives")
	if err := compile.ParsePostDirectives(lines); err != nil {
		for i, line := range lines {
			if perr := compile.ParsePostDirective(line); perr != nil {
				return invalidValue(group, kind, name, path.Index(i), line, perr)
			}
		}
		// Order errors name both directives and are not tied to one line's syntax.
		return invalidValue(group, kind, name, path, strings.Join(lines, "\n"), err)
	}
	return nil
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
