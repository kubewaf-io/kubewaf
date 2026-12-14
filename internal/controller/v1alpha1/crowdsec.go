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
	"strings"

	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	"github.com/kubewaf-io/kubewaf/internal/compile"
	"github.com/kubewaf-io/kubewaf/internal/crowdsec"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// CrowdSecCollectionReconciler translates one collection and sets Ready.
type CrowdSecCollectionReconciler struct {
	client.Client
}

// +kubebuilder:rbac:groups=waf.kubewaf.io,resources=crowdseccollections,verbs=get;list;watch
// +kubebuilder:rbac:groups=waf.kubewaf.io,resources=crowdseccollections/status,verbs=get;update;patch

// Reconcile translates AppSec rules to SecLang and sets Ready.
func (r *CrowdSecCollectionReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	obj := &wafv1alpha1.CrowdSecCollection{}
	if err := r.Get(ctx, req.NamespacedName, obj); err != nil {
		if apierrors.IsNotFound(err) {
			crowdsec.Delete(req.Namespace, req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !obj.DeletionTimestamp.IsZero() {
		crowdsec.Delete(obj.Namespace, obj.Name)
		return ctrl.Result{}, nil
	}
	text, ids, err := crowdsec.Translate(obj.Spec)
	if err == nil && strings.TrimSpace(text) != "" {
		err = compile.Parse(text)
	}
	if err == nil && strings.TrimSpace(text) != "" {
		err = compile.CheckBundle(compile.Bundle{After: text})
	}
	obj.Status.ObservedGeneration = obj.Generation
	obj.Status.SecLang = ""
	obj.Status.RuleIDs = nil
	if err != nil {
		setCondition(&obj.Status.Conditions, obj.Generation, conditionReady, metav1.ConditionFalse, reasonInvalid, err.Error())
		crowdsec.SetReady(obj.Namespace, obj.Name, false)
		return ctrl.Result{}, r.Status().Update(ctx, obj)
	}
	obj.Status.SecLang = text
	obj.Status.RuleIDs = ruleIDs(ids)
	message := "SecLang compiled"
	if text == "" {
		message = "no AppSec rules to compile"
	}
	setCondition(&obj.Status.Conditions, obj.Generation, conditionReady, metav1.ConditionTrue, reasonCompiled, message)
	crowdsec.SetReady(obj.Namespace, obj.Name, true)
	return ctrl.Result{}, r.Status().Update(ctx, obj)
}

func ruleIDs(ids []uint32) []int64 {
	if len(ids) == 0 {
		return nil
	}
	out := make([]int64, len(ids))
	for i, id := range ids {
		out[i] = int64(id)
	}
	return out
}

// SetupWithManager registers the reconciler.
func (r *CrowdSecCollectionReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).For(&wafv1alpha1.CrowdSecCollection{}).Complete(r)
}
