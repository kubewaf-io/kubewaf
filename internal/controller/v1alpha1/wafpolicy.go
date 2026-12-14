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
	"math"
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
	wafpolicyFinalizer = "waf.kubewaf.io/wafpolicy"
	wafpolicyLabel     = "waf.kubewaf.io/wafpolicy"
)

// WAFPolicyReconciler compiles a WAFPolicy to a SecLang bundle and optional
// local BackendTrafficPolicy objects. It does not create SecRule objects.
type WAFPolicyReconciler struct {
	client.Client
	Scheme         *runtime.Scheme
	Registry       *registry.Registry
	ProxyNamespace string
}

// +kubebuilder:rbac:groups=waf.kubewaf.io,resources=wafpolicies,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=waf.kubewaf.io,resources=wafpolicies/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=waf.kubewaf.io,resources=wafpolicies/finalizers,verbs=update
// +kubebuilder:rbac:groups=seclang.kubewaf.io,resources=secrules,verbs=get;list;watch
// +kubebuilder:rbac:groups=seclang.kubewaf.io,resources=secactions,verbs=get;list;watch
// +kubebuilder:rbac:groups=waf.kubewaf.io,resources=includes,verbs=get;list;watch
// +kubebuilder:rbac:groups=waf.kubewaf.io,resources=rulesets,verbs=get;list;watch
// +kubebuilder:rbac:groups=waf.kubewaf.io,resources=crs,verbs=get;list;watch
// +kubebuilder:rbac:groups=waf.kubewaf.io,resources=exclusions,verbs=get;list;watch
// +kubebuilder:rbac:groups=waf.kubewaf.io,resources=crowdseccollections,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups=gateway.envoyproxy.io,resources=backendtrafficpolicies,verbs=get;list;watch;create;update;patch;delete

// Reconcile programs one WAFPolicy.
func (r *WAFPolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	obj := &wafv1alpha1.WAFPolicy{}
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
	if !controllerHasFinalizer(obj, wafpolicyFinalizer) {
		obj.Finalizers = append(obj.Finalizers, wafpolicyFinalizer)
		if err := r.Update(ctx, obj); err != nil {
			return ctrl.Result{}, err
		}
	}
	return r.reconcile(ctx, p, obj)
}

func (r *WAFPolicyReconciler) remove(ctx context.Context, p provider.Provider, obj *wafv1alpha1.WAFPolicy) error {
	if err := r.deleteRateLimits(ctx, obj); err != nil {
		return err
	}
	score.Delete(obj.Namespace, obj.Name)
	if err := p.Delete(ctx, r.Client, obj.Namespace, wafv1alpha1.ObjectName(obj.Name), r.ProxyNamespace); err != nil {
		return err
	}
	if controllerHasFinalizer(obj, wafpolicyFinalizer) {
		obj.Finalizers = removeString(obj.Finalizers, wafpolicyFinalizer)
		return r.Update(ctx, obj)
	}
	return nil
}

func (r *WAFPolicyReconciler) reconcile(ctx context.Context, p provider.Provider, obj *wafv1alpha1.WAFPolicy) (ctrl.Result, error) {
	input, sets, resolved, reason, message := r.resolve(ctx, obj)
	requeue := compile.SoonestExpiry(input.Exclusions, time.Now())
	applyScore(obj, input, sets)
	if !resolved {
		setCondition(&obj.Status.Conditions, obj.Generation, conditionRulesResolved, metav1.ConditionFalse, reason, message)
		if reason == resolve.ReasonRefNotPermitted {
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
	setCondition(&obj.Status.Conditions, obj.Generation, conditionAccepted, metav1.ConditionTrue, reasonReady, "targets are owned by this WAFPolicy")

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

	bundle, err := compile.BuildWAFPolicy(input)
	if err != nil {
		setCondition(&obj.Status.Conditions, obj.Generation, conditionProgrammed, metav1.ConditionFalse, reasonParseError, err.Error())
		return r.finish(ctx, obj, requeue)
	}
	if err := compile.ParseWAFPolicy(bundle); err != nil {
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

func applyScore(obj *wafv1alpha1.WAFPolicy, in compile.WAFPolicyInput, sets []resolve.SetInfo) {
	got := score.Compute(score.Input{
		Spec:       in.Spec,
		Sets:       scoreSets(sets),
		Rules:      append(append([]seclangv1alpha1.SecRule{}, in.Rules...), in.RuleSetRules...),
		Actions:    append(append([]seclangv1alpha1.SecAction{}, in.Actions...), in.RuleSetActions...),
		Exclusions: in.Exclusions,
		CRS:        in.CRS,
		CRSWinner:  in.CRSWinner,
		Overridden: scoreOverrides(in.CRSOverridden),
	})
	obj.Status.Score = &wafv1alpha1.ScoreStatus{
		Value: got.Value, Grade: got.Grade, ObservedGeneration: obj.Generation,
	}
	obj.Status.Findings = publishFindings(got.Findings)
	score.Set(obj.Namespace, obj.Name, got.Value)
}

// maxStatusFindings matches WAFPolicy status.findings MaxItems.
// A range removal can name more rules than fit on the object. The gauge keeps the total.
const maxStatusFindings = 256

func publishFindings(all []wafv1alpha1.Finding) []wafv1alpha1.Finding {
	if len(all) <= maxStatusFindings {
		return all
	}
	out := make([]wafv1alpha1.Finding, maxStatusFindings)
	copy(out, all[:maxStatusFindings-1])
	omitted := len(all) - (maxStatusFindings - 1)
	out[maxStatusFindings-1] = wafv1alpha1.Finding{
		Reason: fmt.Sprintf("%d further findings omitted; the score includes them", omitted),
	}
	return out
}

func crsReadyMessage(in compile.WAFPolicyInput) string {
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

func (r *WAFPolicyReconciler) resolve(ctx context.Context, obj *wafv1alpha1.WAFPolicy) (compile.WAFPolicyInput, []resolve.SetInfo, bool, string, string) {
	return ResolveWAFPolicy(ctx, r.Client, obj)
}

// ResolveWAFPolicy loads the rules, actions, includes, exclusions, and CRS
// objects a WAFPolicy names. ok is false when a ref cannot be resolved.
// Callers that only preview a score must not write status or call score.Set.
func ResolveWAFPolicy(ctx context.Context, c client.Client, obj *wafv1alpha1.WAFPolicy) (compile.WAFPolicyInput, []resolve.SetInfo, bool, string, string) {
	in := compile.WAFPolicyInput{Namespace: obj.Namespace, Name: obj.Name, Spec: obj.Spec}
	selected, err := resolve.New(c).Select(ctx, resolve.Referrer{
		Group: "waf.kubewaf.io", Kind: "WAFPolicy", Namespace: obj.Namespace, Name: obj.Name,
	}, obj.Spec.CustomRules)
	in.Rules = selected.Input.Rules
	in.Actions = selected.Input.Actions
	in.Includes = selected.Input.Includes
	in.CrowdSec = selected.Input.CrowdSec
	in.Exclusions = selected.Exclusions
	if err != nil {
		var re *resolve.Error
		if errors.As(err, &re) {
			return in, nil, false, re.Reason, re.Message
		}
		return in, nil, false, reasonInvalid, err.Error()
	}
	seenID := map[int]string{}
	seenCrowd := map[uint32]string{}
	for _, rule := range in.Rules {
		seenID[rule.Spec.Metadata.ID] = rule.Namespace + "/" + rule.Name
	}
	for _, action := range in.Actions {
		seenID[action.Spec.Metadata.ID] = action.Namespace + "/" + action.Name
	}
	if err := claimCrowdIDs(seenID, seenCrowd, in.CrowdSec); err != nil {
		return in, nil, false, reasonDuplicateID, err.Error()
	}
	in, sets, ok, reason, message := resolveRuleSets(ctx, c, obj, in, seenID, seenCrowd)
	if !ok {
		return in, sets, false, reason, message
	}
	unique, err := compile.DedupeExclusions(in.Exclusions)
	if err != nil {
		if unique != nil {
			in.Exclusions = unique
		}
		return in, sets, false, reasonDuplicateID, err.Error()
	}
	in.Exclusions = unique
	return in, sets, true, "", ""
}

func resolveRuleSets(ctx context.Context, c client.Client, obj *wafv1alpha1.WAFPolicy, in compile.WAFPolicyInput, seenID map[int]string, seenCrowd map[uint32]string) (compile.WAFPolicyInput, []resolve.SetInfo, bool, string, string) {
	if len(obj.Spec.RuleSetRefs) == 0 {
		return in, nil, true, "", ""
	}
	exp, err := resolve.New(c).Expand(ctx, resolve.Referrer{
		Group: "waf.kubewaf.io", Kind: "WAFPolicy", Namespace: obj.Namespace, Name: obj.Name,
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
		if prev, ok := seenID[rule.Spec.Metadata.ID]; ok {
			return in, exp.Sets, false, reasonDuplicateID, fmt.Sprintf("id %d is used by %s and %s", rule.Spec.Metadata.ID, prev, key)
		}
		seenID[rule.Spec.Metadata.ID] = key
	}
	for _, action := range exp.Input.Actions {
		key := action.Namespace + "/" + action.Name
		if prev, ok := seenID[action.Spec.Metadata.ID]; ok {
			return in, exp.Sets, false, reasonDuplicateID, fmt.Sprintf("id %d is used by %s and %s", action.Spec.Metadata.ID, prev, key)
		}
		seenID[action.Spec.Metadata.ID] = key
	}
	if err := claimCrowdIDs(seenID, seenCrowd, exp.Input.CrowdSec); err != nil {
		return in, exp.Sets, false, reasonDuplicateID, err.Error()
	}
	choice, err := resolve.SelectCRS(obj.Namespace, exp.CRS)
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
	in.RuleSetCrowdSec = exp.Input.CrowdSec
	in.Exclusions = append(in.Exclusions, exp.Exclusions...)
	return in, exp.Sets, true, "", ""
}

func claimCrowdIDs(seen map[int]string, crowd map[uint32]string, items []compile.CrowdSecInput) error {
	for _, item := range items {
		who := item.Namespace + "/" + item.Name
		for _, id := range item.IDs {
			if prev, ok := crowd[id]; ok && prev != who {
				return fmt.Errorf("id %d is used by %s and %s", id, prev, who)
			}
			crowd[id] = who
			if id > math.MaxInt32 {
				continue
			}
			n := int(id)
			if prev, ok := seen[n]; ok && prev != who {
				return fmt.Errorf("id %d is used by %s and %s", id, prev, who)
			}
			seen[n] = who
		}
	}
	return nil
}

func applyCRSChoice(in compile.WAFPolicyInput, choice resolve.CRSChoice) compile.WAFPolicyInput {
	in.CRS = choice.Spec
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

func (r *WAFPolicyReconciler) dualAttachment(ctx context.Context, obj *wafv1alpha1.WAFPolicy) (bool, string, error) {
	var others wafv1alpha1.WAFPolicyList
	if err := r.List(ctx, &others, client.InNamespace(obj.Namespace)); err != nil {
		return false, "", err
	}
	for i := range others.Items {
		other := &others.Items[i]
		if other.Name == obj.Name || !other.DeletionTimestamp.IsZero() {
			continue
		}
		if overlap(obj.Spec.TargetRefs, other.Spec.TargetRefs) {
			return true, fmt.Sprintf("WAFPolicy %s already targets the same resource", other.Name), nil
		}
	}
	return false, "", nil
}

func (r *WAFPolicyReconciler) syncRateLimits(ctx context.Context, obj *wafv1alpha1.WAFPolicy) error {
	want := map[string]wafv1alpha1.RateLimit{}
	for _, rl := range obj.Spec.RateLimit {
		want[wafv1alpha1.RateLimitPolicyName(obj.Name, rl.Name)] = rl
	}
	var existing egv1a1.BackendTrafficPolicyList
	if err := r.List(ctx, &existing, client.InNamespace(obj.Namespace), client.MatchingLabels{wafpolicyLabel: obj.Name}); err != nil {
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

func (r *WAFPolicyReconciler) upsertRateLimit(ctx context.Context, obj *wafv1alpha1.WAFPolicy, name string, rl wafv1alpha1.RateLimit) error {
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
				wafpolicyLabel:                 obj.Name,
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

func (r *WAFPolicyReconciler) deleteRateLimits(ctx context.Context, obj *wafv1alpha1.WAFPolicy) error {
	var existing egv1a1.BackendTrafficPolicyList
	if err := r.List(ctx, &existing, client.InNamespace(obj.Namespace), client.MatchingLabels{wafpolicyLabel: obj.Name}); err != nil {
		return err
	}
	for i := range existing.Items {
		if err := r.Delete(ctx, &existing.Items[i]); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	return nil
}

func (r *WAFPolicyReconciler) finish(ctx context.Context, obj *wafv1alpha1.WAFPolicy, after time.Duration) (ctrl.Result, error) {
	if err := r.writeStatus(ctx, obj); err != nil {
		return ctrl.Result{}, err
	}
	if after <= 0 {
		return ctrl.Result{}, nil
	}
	return ctrl.Result{RequeueAfter: after}, nil
}

func (r *WAFPolicyReconciler) writeStatus(ctx context.Context, obj *wafv1alpha1.WAFPolicy) error {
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

// SetupWithManager registers the WAFPolicy controller.
func (r *WAFPolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	b := ctrl.NewControllerManagedBy(mgr).
		For(&wafv1alpha1.WAFPolicy{}).
		Watches(&seclangv1alpha1.SecRule{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll)).
		Watches(&seclangv1alpha1.SecAction{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll)).
		Watches(&wafv1alpha1.Include{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll)).
		Watches(&wafv1alpha1.RuleSet{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll)).
		Watches(&wafv1alpha1.CRS{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll)).
		Watches(&wafv1alpha1.Exclusion{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll)).
		Watches(&wafv1alpha1.CrowdSecCollection{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll)).
		Watches(&corev1.ConfigMap{}, handler.EnqueueRequestsFromMapFunc(r.requestsForSecLang)).
		Watches(&gatewayv1.Gateway{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll)).
		Watches(&gatewayv1.GatewayClass{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll)).
		Watches(&gatewayv1.HTTPRoute{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll)).
		Watches(&egv1a1.BackendTrafficPolicy{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll)).
		// Namespace label changes grant or revoke Selector access, including a
		// RuleSet hop whose consumer is that namespace. Requeue every WAFPolicy.
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.requestsAll))
	if p, ok := r.Registry.Get(provider.NameEnvoyGateway); ok {
		for _, watched := range p.WatchObjects() {
			b = b.Watches(watched, handler.EnqueueRequestsFromMapFunc(r.requestsAll))
		}
	}
	return b.Complete(r)
}

func (r *WAFPolicyReconciler) requestsForSecLang(ctx context.Context, obj client.Object) []ctrl.Request {
	if obj.GetNamespace() != r.ProxyNamespace {
		return nil
	}
	if obj.GetName() != compile.ConfigMapName {
		return nil
	}
	return r.requestsAll(ctx, obj)
}

func (r *WAFPolicyReconciler) requestsAll(ctx context.Context, _ client.Object) []ctrl.Request {
	var list wafv1alpha1.WAFPolicyList
	if err := r.List(ctx, &list); err != nil {
		return nil
	}
	out := make([]ctrl.Request, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: list.Items[i].Namespace, Name: list.Items[i].Name}})
	}
	return out
}
