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
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	egv1a1 "github.com/envoyproxy/gateway/api/v1alpha1"
	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	"github.com/kubewaf-io/kubewaf/internal/compile"
	"github.com/kubewaf-io/kubewaf/internal/provider"
	"github.com/kubewaf-io/kubewaf/internal/provider/registry"
	"github.com/kubewaf-io/kubewaf/internal/resolve"
	"github.com/kubewaf-io/kubewaf/internal/score"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

const (
	protectionFinalizer = "waf.kubewaf.io/protection"
	protectionLabel     = "waf.kubewaf.io/protection"
)

// ProtectionReconciler compiles a Protection to a SecLang bundle and optional
// local BackendTrafficPolicy objects. It does not create SecRule objects.
type ProtectionReconciler struct {
	client.Client
	Scheme         *runtime.Scheme
	Registry       *registry.Registry
	ProxyNamespace string
	// WatchReferenceGrants is set when gateway.networking.k8s.io/v1 ReferenceGrant is served.
	WatchReferenceGrants bool
}

// +kubebuilder:rbac:groups=waf.kubewaf.io,resources=protections,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=waf.kubewaf.io,resources=protections/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=waf.kubewaf.io,resources=protections/finalizers,verbs=update
// +kubebuilder:rbac:groups=seclang.kubewaf.io,resources=secrules,verbs=get;list;watch
// +kubebuilder:rbac:groups=seclang.kubewaf.io,resources=secactions,verbs=get;list;watch
// +kubebuilder:rbac:groups=seclang.kubewaf.io,resources=includes,verbs=get;list;watch
// +kubebuilder:rbac:groups=seclang.kubewaf.io,resources=rulesets,verbs=get;list;watch
// +kubebuilder:rbac:groups=seclang.kubewaf.io,resources=crs,verbs=get;list;watch
// +kubebuilder:rbac:groups=seclang.kubewaf.io,resources=exclusions,verbs=get;list;watch
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=referencegrants,verbs=get;list;watch
// +kubebuilder:rbac:groups=gateway.envoyproxy.io,resources=backendtrafficpolicies,verbs=get;list;watch;create;update;patch;delete

// Reconcile programs one Protection.
func (r *ProtectionReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	obj := &wafv1alpha1.Protection{}
	if err := r.Get(ctx, req.NamespacedName, obj); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	p, ok := r.Registry.Get(provider.NameEnvoyGateway)
	if !ok {
		return ctrl.Result{}, fmt.Errorf("provider %s is not registered", provider.NameEnvoyGateway)
	}
	if !obj.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, r.remove(ctx, p, obj)
	}
	if !controllerHasFinalizer(obj, protectionFinalizer) {
		obj.Finalizers = append(obj.Finalizers, protectionFinalizer)
		if err := r.Update(ctx, obj); err != nil {
			return ctrl.Result{}, err
		}
	}
	return r.reconcile(ctx, p, obj)
}

func (r *ProtectionReconciler) remove(ctx context.Context, p provider.Provider, obj *wafv1alpha1.Protection) error {
	if err := r.deleteRateLimits(ctx, obj); err != nil {
		return err
	}
	score.Delete(obj.Namespace, obj.Name)
	if err := p.Delete(ctx, r.Client, obj.Namespace, wafv1alpha1.ObjectName(obj.Name), r.ProxyNamespace); err != nil {
		return err
	}
	if controllerHasFinalizer(obj, protectionFinalizer) {
		obj.Finalizers = removeString(obj.Finalizers, protectionFinalizer)
		return r.Update(ctx, obj)
	}
	return nil
}

func (r *ProtectionReconciler) reconcile(ctx context.Context, p provider.Provider, obj *wafv1alpha1.Protection) (ctrl.Result, error) {
	input, sets, resolved, reason, message := r.resolve(ctx, obj)
	requeue := compile.SoonestExpiry(input.Exclusions, time.Now())
	applyScore(obj, input, sets)
	if !resolved {
		setCondition(&obj.Status.Conditions, obj.Generation, conditionRulesResolved, metav1.ConditionFalse, reason, message)
		if reason == resolve.ReasonRefNotPermitted || reason == resolve.ReasonReferenceGrantUnavailable {
			if err := p.Retract(ctx, r.Client, obj.Namespace, wafv1alpha1.ObjectName(obj.Name)); err != nil {
				return ctrl.Result{}, err
			}
			setCondition(&obj.Status.Conditions, obj.Generation, conditionProgrammed, metav1.ConditionFalse, reason, "extension policy removed because the reference is not permitted")
		}
		return r.finish(ctx, obj, requeue)
	}
	ready := "rules are ready"
	if msg := crsReadyMessage(input); msg != "" {
		ready = msg
	}
	setCondition(&obj.Status.Conditions, obj.Generation, conditionRulesResolved, metav1.ConditionTrue, reasonReady, ready)

	conflict, message, err := r.dualAttachment(ctx, obj)
	if err != nil {
		return ctrl.Result{}, err
	}
	if conflict {
		setCondition(&obj.Status.Conditions, obj.Generation, conditionAccepted, metav1.ConditionFalse, reasonDualAttachment, message)
		_ = p.Retract(ctx, r.Client, obj.Namespace, wafv1alpha1.ObjectName(obj.Name))
		_ = r.deleteRateLimits(ctx, obj)
		setCondition(&obj.Status.Conditions, obj.Generation, conditionProgrammed, metav1.ConditionFalse, reasonDualAttachment, message)
		return r.finish(ctx, obj, requeue)
	}
	setCondition(&obj.Status.Conditions, obj.Generation, conditionAccepted, metav1.ConditionTrue, reasonReady, "targets are owned by this protection")

	gateways, reason, message, err := gatewaysFor(ctx, r.Client, obj.Namespace, obj.Spec.TargetRefs)
	if err != nil {
		return ctrl.Result{}, err
	}
	if reason != "" {
		setCondition(&obj.Status.Conditions, obj.Generation, conditionAccepted, metav1.ConditionFalse, reason, message)
		return r.finish(ctx, obj, requeue)
	}
	module := obj.Spec.ModuleName
	if module == "" {
		module = "composer"
	}
	engine, err := p.CheckEngine(ctx, r.Client, gateways, module, r.ProxyNamespace)
	if err != nil {
		return ctrl.Result{}, err
	}
	obj.Status.GatewayName = engine.GatewayName
	obj.Status.EnvoyProxyNamespace = engine.EnvoyProxyNamespace
	obj.Status.EnvoyProxyName = engine.EnvoyProxyName
	if !engine.Ready {
		setCondition(&obj.Status.Conditions, obj.Generation, conditionEngineReady, metav1.ConditionFalse, engine.Reason, engine.Message)
		_ = p.Retract(ctx, r.Client, obj.Namespace, wafv1alpha1.ObjectName(obj.Name))
		setCondition(&obj.Status.Conditions, obj.Generation, conditionProgrammed, metav1.ConditionFalse, engine.Reason, "extension policy removed because the engine is not ready")
		return r.finish(ctx, obj, requeue)
	}
	setCondition(&obj.Status.Conditions, obj.Generation, conditionEngineReady, metav1.ConditionTrue, reasonReady, engine.Message)

	bundle, err := compile.BuildProtection(input)
	if err != nil {
		setCondition(&obj.Status.Conditions, obj.Generation, conditionProgrammed, metav1.ConditionFalse, reasonParseError, err.Error())
		return r.finish(ctx, obj, requeue)
	}
	if err := compile.ParseProtection(bundle); err != nil {
		setCondition(&obj.Status.Conditions, obj.Generation, conditionProgrammed, metav1.ConditionFalse, reasonParseError, err.Error())
		return r.finish(ctx, obj, requeue)
	}
	if len(bundle.Files) > 0 && !engine.Mounted {
		setCondition(&obj.Status.Conditions, obj.Generation, conditionEngineReady, metav1.ConditionFalse, provider.ReasonMountMissing, "data files need the kubewaf-seclang volume")
		_ = p.Retract(ctx, r.Client, obj.Namespace, wafv1alpha1.ObjectName(obj.Name))
		setCondition(&obj.Status.Conditions, obj.Generation, conditionProgrammed, metav1.ConditionFalse, provider.ReasonMountMissing, "extension policy removed because data files are not mounted")
		return r.finish(ctx, obj, requeue)
	}
	if err := p.Apply(ctx, r.Client, bundle, obj.Spec.TargetRefs, r.ProxyNamespace); err != nil {
		setCondition(&obj.Status.Conditions, obj.Generation, conditionProgrammed, metav1.ConditionFalse, applyReason(err), err.Error())
		return r.finish(ctx, obj, requeue)
	}
	if err := r.syncRateLimits(ctx, obj); err != nil {
		return ctrl.Result{}, err
	}
	obj.Status.SecLangHash = bundle.Hash
	obj.Status.RulesLoaded = int32(len(input.Rules) + len(input.RuleSetRules))
	obj.Status.ActionsLoaded = int32(len(input.Actions) + len(input.RuleSetActions))
	obj.Status.IncludesLoaded = int32(len(input.Includes) + len(input.RuleSetIncludes))
	obj.Status.EnvoyExtensionPolicyName = "kubewaf-" + wafv1alpha1.ObjectName(obj.Name)
	obj.Status.ConfigMapName = compile.ConfigMapName
	obj.Status.ConfigMapNamespace = r.ProxyNamespace
	view, err := p.Programmed(ctx, r.Client, obj.Namespace, wafv1alpha1.ObjectName(obj.Name))
	if err != nil {
		return ctrl.Result{}, err
	}
	if view.Accepted {
		setCondition(&obj.Status.Conditions, obj.Generation, conditionProgrammed, metav1.ConditionTrue, reasonReady, "EnvoyExtensionPolicy is accepted")
		return r.finish(ctx, obj, requeue)
	}
	if view.Reason == "" {
		view.Reason = reasonPending
	}
	setCondition(&obj.Status.Conditions, obj.Generation, conditionProgrammed, metav1.ConditionFalse, view.Reason, view.Message)
	return r.finish(ctx, obj, requeue)
}

func applyScore(obj *wafv1alpha1.Protection, in compile.ProtectionInput, sets []resolve.SetInfo) {
	got := score.Compute(score.Input{
		Spec:       in.Spec,
		Sets:       scoreSets(sets),
		Rules:      append(append([]seclangv1alpha1.SecRule{}, in.Rules...), in.RuleSetRules...),
		Actions:    append(append([]seclangv1alpha1.SecAction{}, in.Actions...), in.RuleSetActions...),
		Exclusions: in.Exclusions,
		CRSWinner:  in.CRSWinner,
		Overridden: scoreOverrides(in.CRSOverridden),
	})
	obj.Status.Score = &wafv1alpha1.ScoreStatus{
		Value: got.Value, Grade: got.Grade, ObservedGeneration: obj.Generation,
	}
	obj.Status.Findings = got.Findings
	score.Set(obj.Namespace, obj.Name, got.Value)
}

func crsReadyMessage(in compile.ProtectionInput) string {
	if in.CRSWinner == "" || len(in.CRSOverridden) == 0 {
		return ""
	}
	names := make([]string, len(in.CRSOverridden))
	for i, o := range in.CRSOverridden {
		names[i] = o.Namespace + "/" + o.Name
	}
	return "rules are ready; " + in.CRSWinner + " overrode " + strings.Join(names, ", ")
}

func scoreOverrides(notes []compile.CRSNote) []score.OverriddenCRS {
	out := make([]score.OverriddenCRS, len(notes))
	for i, n := range notes {
		out[i] = score.OverriddenCRS{Namespace: n.Namespace, Name: n.Name, Paranoia: n.Paranoia}
	}
	return out
}

func scoreSets(sets []resolve.SetInfo) []score.Included {
	out := make([]score.Included, len(sets))
	for i, s := range sets {
		out[i] = score.Included{Kind: s.Kind, Namespace: s.Namespace, Name: s.Name, Labels: s.Labels}
	}
	return out
}

func (r *ProtectionReconciler) resolve(ctx context.Context, obj *wafv1alpha1.Protection) (compile.ProtectionInput, []resolve.SetInfo, bool, string, string) {
	return ResolveProtection(ctx, r.Client, obj)
}

// ResolveProtection loads the rules, actions, includes, exclusions, and CRS
// objects a Protection names. ok is false when a ref cannot be resolved.
// Callers that only preview a score must not write status or call score.Set.
func ResolveProtection(ctx context.Context, c client.Client, obj *wafv1alpha1.Protection) (compile.ProtectionInput, []resolve.SetInfo, bool, string, string) {
	in := compile.ProtectionInput{Namespace: obj.Namespace, Name: obj.Name, Spec: obj.Spec}
	seenID := map[int]string{}
	for _, sel := range obj.Spec.CustomRules {
		switch sel.Kind {
		case "SecRule":
			rules, ok, reason, message := listRules(ctx, c, obj.Namespace, sel)
			if !ok {
				return in, nil, false, reason, message
			}
			if len(rules) == 0 && sel.Selector != nil {
				return in, nil, false, reasonSelectorEmpty, "selector matched no SecRule"
			}
			for _, rule := range rules {
				if !ready(rule.Status.Conditions) {
					return in, nil, false, reasonNotReady, fmt.Sprintf("SecRule %s is not Ready", rule.Name)
				}
				if prev, ok := seenID[rule.Spec.Metadata.ID]; ok && prev != rule.Name {
					return in, nil, false, reasonDuplicateID, fmt.Sprintf("id %d is used by %s and %s", rule.Spec.Metadata.ID, prev, rule.Name)
				}
				seenID[rule.Spec.Metadata.ID] = rule.Name
				in.Rules = append(in.Rules, rule)
			}
		case "SecAction":
			actions, ok, reason, message := listActions(ctx, c, obj.Namespace, sel)
			if !ok {
				return in, nil, false, reason, message
			}
			if len(actions) == 0 && sel.Selector != nil {
				return in, nil, false, reasonSelectorEmpty, "selector matched no SecAction"
			}
			for _, action := range actions {
				if !ready(action.Status.Conditions) {
					return in, nil, false, reasonNotReady, fmt.Sprintf("SecAction %s is not Ready", action.Name)
				}
				in.Actions = append(in.Actions, action)
			}
		case "Include":
			includes, ok, reason, message := listIncludes(ctx, c, obj.Namespace, sel)
			if !ok {
				return in, nil, false, reason, message
			}
			if len(includes) == 0 && sel.Selector != nil {
				return in, nil, false, reasonSelectorEmpty, "selector matched no Include"
			}
			for _, inc := range includes {
				if !ready(inc.Status.Conditions) {
					return in, nil, false, reasonNotReady, fmt.Sprintf("Include %s is not Ready", inc.Name)
				}
				content, err := includeContent(ctx, c, obj.Namespace, inc)
				if err != nil {
					return in, nil, false, reasonNotFound, err.Error()
				}
				in.Includes = append(in.Includes, compile.IncludeInput{Include: inc, Content: content})
			}
		case "Exclusion":
			found, ok, reason, message := listExclusions(ctx, c, obj.Namespace, sel)
			if !ok {
				return in, nil, false, reason, message
			}
			if len(found) == 0 && sel.Selector != nil {
				return in, nil, false, reasonSelectorEmpty, "selector matched no Exclusion"
			}
			in.Exclusions = append(in.Exclusions, found...)
		default:
			return in, nil, false, reasonInvalid, fmt.Sprintf("unsupported custom rule kind %s; exclusions are an Exclusion object, not a SecRule", sel.Kind)
		}
	}
	return resolveRuleSets(ctx, c, obj, in, seenID)
}

func resolveRuleSets(ctx context.Context, c client.Client, obj *wafv1alpha1.Protection, in compile.ProtectionInput, seenID map[int]string) (compile.ProtectionInput, []resolve.SetInfo, bool, string, string) {
	if len(obj.Spec.RuleSetRefs) == 0 {
		return in, nil, true, "", ""
	}
	exp, err := resolve.New(c).Expand(ctx, resolve.Referrer{
		Group: "waf.kubewaf.io", Kind: "Protection", Namespace: obj.Namespace, Name: obj.Name,
	}, obj.Spec.RuleSetRefs)
	if err != nil {
		var re *resolve.Error
		if errors.As(err, &re) {
			return in, exp.Sets, false, re.Reason, re.Message
		}
		return in, exp.Sets, false, reasonInvalid, err.Error()
	}
	for _, rule := range exp.Input.Rules {
		key := rule.Namespace + "/" + rule.Name
		if prev, ok := seenID[rule.Spec.Metadata.ID]; ok && prev != key {
			return in, exp.Sets, false, reasonDuplicateID, fmt.Sprintf("id %d is used by %s and %s", rule.Spec.Metadata.ID, prev, key)
		}
	}
	choice, err := resolve.SelectCRS(obj.Namespace, in.Spec.CRS, exp.CRS)
	if err != nil {
		var re *resolve.Error
		if errors.As(err, &re) {
			return in, exp.Sets, false, re.Reason, re.Message
		}
		return in, exp.Sets, false, reasonInvalid, err.Error()
	}
	in = applyCRSChoice(in, choice)
	in.RuleSetRules = exp.Input.Rules
	in.RuleSetActions = exp.Input.Actions
	in.RuleSetIncludes = exp.Input.Includes
	in.Exclusions = append(in.Exclusions, exp.Exclusions...)
	return in, exp.Sets, true, "", ""
}

func applyCRSChoice(in compile.ProtectionInput, choice resolve.CRSChoice) compile.ProtectionInput {
	in.Spec.CRS = choice.Spec
	in.CRSWinner = choice.Winner
	for _, hit := range choice.Overridden {
		in.CRSOverridden = append(in.CRSOverridden, compile.CRSNote{
			Namespace: hit.Object.Namespace,
			Name:      hit.Object.Name,
			Paranoia:  hit.Object.Spec.Paranoia,
		})
	}
	return in
}

func (r *ProtectionReconciler) dualAttachment(ctx context.Context, obj *wafv1alpha1.Protection) (bool, string, error) {
	var others wafv1alpha1.ProtectionList
	if err := r.List(ctx, &others, client.InNamespace(obj.Namespace)); err != nil {
		return false, "", err
	}
	for i := range others.Items {
		other := &others.Items[i]
		if other.Name == obj.Name || !other.DeletionTimestamp.IsZero() {
			continue
		}
		if overlap(obj.Spec.TargetRefs, other.Spec.TargetRefs) {
			return true, fmt.Sprintf("Protection %s already targets the same resource", other.Name), nil
		}
	}
	var policies seclangv1alpha1.SecPolicyList
	if err := r.List(ctx, &policies, client.InNamespace(obj.Namespace)); err != nil {
		return false, "", err
	}
	for i := range policies.Items {
		policy := &policies.Items[i]
		if !policy.DeletionTimestamp.IsZero() {
			continue
		}
		if overlap(obj.Spec.TargetRefs, policy.Spec.TargetRefs) {
			return true, fmt.Sprintf("SecPolicy %s already targets the same resource", policy.Name), nil
		}
	}
	return false, "", nil
}

func (r *ProtectionReconciler) syncRateLimits(ctx context.Context, obj *wafv1alpha1.Protection) error {
	want := map[string]wafv1alpha1.RateLimit{}
	for _, rl := range obj.Spec.RateLimit {
		want[wafv1alpha1.RateLimitPolicyName(obj.Name, rl.Name)] = rl
	}
	var existing egv1a1.BackendTrafficPolicyList
	if err := r.List(ctx, &existing, client.InNamespace(obj.Namespace), client.MatchingLabels{protectionLabel: obj.Name}); err != nil {
		return err
	}
	for i := range existing.Items {
		item := &existing.Items[i]
		if _, ok := want[item.Name]; ok {
			continue
		}
		if err := r.Delete(ctx, item); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	names := make([]string, 0, len(want))
	for name, rl := range want {
		if err := r.upsertRateLimit(ctx, obj, name, rl); err != nil {
			return err
		}
		names = append(names, name)
	}
	slices.Sort(names)
	obj.Status.RateLimitPolicies = names
	return nil
}

func (r *ProtectionReconciler) upsertRateLimit(ctx context.Context, obj *wafv1alpha1.Protection, name string, rl wafv1alpha1.RateLimit) error {
	unit := egv1a1.RateLimitUnit(rl.Unit)
	if unit == "" {
		unit = egv1a1.RateLimitUnitSecond
	}
	desired := &egv1a1.BackendTrafficPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: obj.Namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "kubewaf",
				protectionLabel:                obj.Name,
			},
		},
		Spec: egv1a1.BackendTrafficPolicySpec{
			PolicyTargetReferences: egv1a1.PolicyTargetReferences{
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					LocalPolicyTargetReference: rl.TargetRef,
				}},
			},
			RateLimit: &egv1a1.RateLimitSpec{Local: &egv1a1.LocalRateLimit{Rules: []egv1a1.RateLimitRule{{
				Limit: egv1a1.RateLimitValue{Requests: uint32(rl.Requests), Unit: unit},
			}}}},
		},
	}
	current := &egv1a1.BackendTrafficPolicy{}
	err := r.Get(ctx, types.NamespacedName{Namespace: obj.Namespace, Name: name}, current)
	if apierrors.IsNotFound(err) {
		return r.Create(ctx, desired)
	}
	if err != nil {
		return err
	}
	current.Labels = desired.Labels
	current.Spec.PolicyTargetReferences = desired.Spec.PolicyTargetReferences
	current.Spec.RateLimit = desired.Spec.RateLimit
	return r.Update(ctx, current)
}

func (r *ProtectionReconciler) deleteRateLimits(ctx context.Context, obj *wafv1alpha1.Protection) error {
	var existing egv1a1.BackendTrafficPolicyList
	if err := r.List(ctx, &existing, client.InNamespace(obj.Namespace), client.MatchingLabels{protectionLabel: obj.Name}); err != nil {
		return err
	}
	for i := range existing.Items {
		if err := r.Delete(ctx, &existing.Items[i]); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	return nil
}

func (r *ProtectionReconciler) finish(ctx context.Context, obj *wafv1alpha1.Protection, after time.Duration) (ctrl.Result, error) {
	if err := r.writeStatus(ctx, obj); err != nil {
		return ctrl.Result{}, err
	}
	if after <= 0 {
		return ctrl.Result{}, nil
	}
	return ctrl.Result{RequeueAfter: after}, nil
}

func (r *ProtectionReconciler) writeStatus(ctx context.Context, obj *wafv1alpha1.Protection) error {
	ready := apimeta.IsStatusConditionTrue(obj.Status.Conditions, conditionRulesResolved) &&
		apimeta.IsStatusConditionTrue(obj.Status.Conditions, conditionAccepted) &&
		apimeta.IsStatusConditionTrue(obj.Status.Conditions, conditionEngineReady) &&
		apimeta.IsStatusConditionTrue(obj.Status.Conditions, conditionProgrammed)
	if ready {
		setCondition(&obj.Status.Conditions, obj.Generation, conditionReady, metav1.ConditionTrue, reasonReady, "rules are programmed on a ready engine")
	} else {
		setCondition(&obj.Status.Conditions, obj.Generation, conditionReady, metav1.ConditionFalse, reasonPending, "not all attachment conditions are True")
	}
	return r.Status().Update(ctx, obj)
}

func applyReason(err error) string {
	if errors.Is(err, provider.ErrDataFileConflict) {
		return reasonDataFileConflict
	}
	if errors.Is(err, provider.ErrConfigMapTooLarge) {
		return reasonConfigMapTooLarge
	}
	return reasonParseError
}

// SetupWithManager registers the Protection controller.
func (r *ProtectionReconciler) SetupWithManager(mgr ctrl.Manager) error {
	b := ctrl.NewControllerManagedBy(mgr).
		For(&wafv1alpha1.Protection{}).
		Watches(&seclangv1alpha1.SecRule{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll)).
		Watches(&seclangv1alpha1.SecAction{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll)).
		Watches(&seclangv1alpha1.Include{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll)).
		Watches(&seclangv1alpha1.RuleSet{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll)).
		Watches(&seclangv1alpha1.CRS{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll)).
		Watches(&seclangv1alpha1.Exclusion{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll)).
		Watches(&seclangv1alpha1.SecPolicy{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll)).
		Watches(&corev1.ConfigMap{}, handler.EnqueueRequestsFromMapFunc(r.requestsForSecLang)).
		Watches(&gatewayv1.Gateway{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll)).
		Watches(&gatewayv1.GatewayClass{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll)).
		Watches(&gatewayv1.HTTPRoute{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll)).
		Watches(&egv1a1.BackendTrafficPolicy{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll))
	if r.WatchReferenceGrants {
		b = b.Watches(&gatewayv1.ReferenceGrant{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll))
	}
	if p, ok := r.Registry.Get(provider.NameEnvoyGateway); ok {
		for _, watched := range p.WatchObjects() {
			b = b.Watches(watched, handler.EnqueueRequestsFromMapFunc(r.requestsAll))
		}
	}
	return b.Complete(r)
}

func (r *ProtectionReconciler) requestsForSecLang(ctx context.Context, obj client.Object) []ctrl.Request {
	if obj.GetNamespace() != r.ProxyNamespace {
		return nil
	}
	if obj.GetName() != compile.ConfigMapName {
		return nil
	}
	return r.requestsAll(ctx, obj)
}

func (r *ProtectionReconciler) requestsAll(ctx context.Context, _ client.Object) []ctrl.Request {
	var list wafv1alpha1.ProtectionList
	if err := r.List(ctx, &list); err != nil {
		return nil
	}
	out := make([]ctrl.Request, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: list.Items[i].Namespace, Name: list.Items[i].Name}})
	}
	return out
}
