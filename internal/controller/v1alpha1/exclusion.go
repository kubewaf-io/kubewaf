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
	"time"

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	"github.com/kubewaf-io/kubewaf/internal/compile"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const conditionExpired = "Expired"

// ExclusionReconciler marks an Exclusion Ready or Expired.
type ExclusionReconciler struct {
	client.Client
}

// +kubebuilder:rbac:groups=seclang.kubewaf.io,resources=exclusions,verbs=get;list;watch
// +kubebuilder:rbac:groups=seclang.kubewaf.io,resources=exclusions/status,verbs=get;update;patch

// Reconcile validates the exclusion and requeues at expiresAt.
func (r *ExclusionReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	obj := &seclangv1alpha1.Exclusion{}
	if err := r.Get(ctx, req.NamespacedName, obj); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !obj.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	now := time.Now()
	obj.Status.ObservedGeneration = obj.Generation
	obj.Status.RuleID = 0
	err := compile.ValidateExclusion(obj)
	switch {
	case err != nil:
		setCondition(&obj.Status.Conditions, obj.Generation, conditionReady, metav1.ConditionFalse, reasonInvalid, err.Error())
		setCondition(&obj.Status.Conditions, obj.Generation, conditionExpired, metav1.ConditionFalse, reasonInvalid, "exclusion is invalid")
	case compile.Expired(obj, now):
		setCondition(&obj.Status.Conditions, obj.Generation, conditionReady, metav1.ConditionFalse, "Expired", "expiresAt has passed; the exclusion is not rendered")
		setCondition(&obj.Status.Conditions, obj.Generation, conditionExpired, metav1.ConditionTrue, "Expired", obj.Spec.Reason)
	default:
		setCondition(&obj.Status.Conditions, obj.Generation, conditionReady, metav1.ConditionTrue, reasonCompiled, obj.Spec.Reason)
		setCondition(&obj.Status.Conditions, obj.Generation, conditionExpired, metav1.ConditionFalse, reasonCompiled, "exclusion is active")
		if matched(obj) {
			obj.Status.RuleID = int32(compile.ExclusionRuleID(obj.Namespace, obj.Name))
		}
	}
	if err := r.Status().Update(ctx, obj); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: compile.SoonestExpiry([]seclangv1alpha1.Exclusion{*obj}, now)}, nil
}

func matched(obj *seclangv1alpha1.Exclusion) bool {
	return obj.Spec.Match != nil && (len(obj.Spec.Match.Paths) > 0 || len(obj.Spec.Match.Methods) > 0)
}

// SetupWithManager registers the reconciler.
func (r *ExclusionReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).For(&seclangv1alpha1.Exclusion{}).Complete(r)
}
