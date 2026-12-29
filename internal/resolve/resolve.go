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

// Package resolve expands WAFPolicy rules and RuleSet references.
// A cross-namespace name is allowed only when wafv1alpha1.Permit says the
// target's allowedNamespaces permits the referrer's namespace. RuleSet, CRS,
// Include, Exclusion, and CrowdSecCollection carry that field. SecRule and
// SecAction do not: a cross-namespace name of those kinds is refused. Each hop
// is checked on its own, so a WAFPolicy grant does not authorize a nested
// RuleSet to pull a CRS from a third namespace. The target is read in order to
// apply its policy. A missing target is NotFound. A target that exists and
// does not permit the namespace is RefNotPermitted.
package resolve

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"

	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"

	seclangv1alpha1 "github.com/kubewaf-io/kubewaf/api/seclang/v1alpha1"
	"github.com/kubewaf-io/kubewaf/internal/compile"
	"github.com/kubewaf-io/kubewaf/internal/crowdsec"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	ReasonNotFound        = "NotFound"
	ReasonNotReady        = "NotReady"
	ReasonSelectorEmpty   = "SelectorEmpty"
	ReasonDuplicateID     = "DuplicateID"
	ReasonDuplicate       = "Duplicate"
	ReasonCycle           = "Cycle"
	ReasonInvalidRef      = "InvalidRef"
	ReasonDepthExceeded   = "DepthExceeded"
	ReasonRefNotPermitted = "RefNotPermitted"
	ReasonCRSConflict     = "CRSConflict"

	maxDepth    = 8
	maxExpanded = 1024
)

// Error is a resolution failure the controller copies onto RulesResolved.
type Error struct {
	Reason  string
	Message string
	// Namespace, Kind, and Name identify the object when the failure is about one.
	// FromNamespace is the referrer namespace. Admission uses these so a missing
	// object in another namespace is not reported differently from a denial.
	Namespace     string
	Kind          string
	Name          string
	FromNamespace string
}

func (e *Error) Error() string { return e.Message }

func invalid(format string, args ...any) error {
	return &Error{Reason: ReasonInvalidRef, Message: fmt.Sprintf(format, args...)}
}

// Referrer is the object that owns a reference edge.
type Referrer struct {
	Group     string
	Kind      string
	Namespace string
	Name      string
}

// Resolver reads rules and sets.
type Resolver struct {
	Client client.Client
}

// New returns a resolver.
func New(c client.Client) *Resolver { return &Resolver{Client: c} }

// Policy expands rules and then ruleSetRefs for one WAFPolicy.
// rules stay in the policy namespace. ruleSetRefs may name another namespace.
func (r *Resolver) Policy(ctx context.Context, namespace, name string, rules []wafv1alpha1.RuleSelector, refs []wafv1alpha1.ObjectRef) (compile.Input, error) {
	st := &state{seen: map[string]struct{}{}, seenID: map[int]string{}}
	self := Referrer{Group: wafv1alpha1.GroupName, Kind: "WAFPolicy", Namespace: namespace, Name: name}
	if err := st.selectRules(ctx, r, self, rules); err != nil {
		return st.in, err
	}
	for _, ref := range refs {
		if ref.Kind != wafv1alpha1.KindRuleSet {
			return st.in, invalid("ruleSetRefs kind %s is not a RuleSet", ref.Kind)
		}
		if err := st.expand(ctx, r, self, ref, 0, true); err != nil {
			return st.in, err
		}
	}
	if st.count == 0 {
		return st.in, &Error{Reason: ReasonNotFound, Message: "policy selected no objects"}
	}
	return st.in, nil
}

// SetInfo is one RuleSet visited while expanding refs.
type SetInfo struct {
	Kind      string
	Namespace string
	Name      string
	Labels    map[string]string
}

// Expansion is the compiled objects plus the sets and CRS objects that were opened.
type Expansion struct {
	Input      compile.Input
	Sets       []SetInfo
	CRS        []CRSHit
	Exclusions []wafv1alpha1.Exclusion
}

// Select expands same-namespace custom rules.
// It is the same walk Expand uses, so id checks and Ready checks are not copied.
func (r *Resolver) Select(ctx context.Context, from Referrer, sels []wafv1alpha1.RuleSelector) (Expansion, error) {
	st := &state{seen: map[string]struct{}{}, seenID: map[int]string{}}
	err := st.selectRules(ctx, r, from, sels)
	return Expansion{Input: st.in, Sets: st.sets, CRS: st.crs, Exclusions: st.exclusions}, err
}

func (s *state) selectRules(ctx context.Context, r *Resolver, from Referrer, sels []wafv1alpha1.RuleSelector) error {
	for _, sel := range sels {
		group, ok := groupForKind(sel.Kind)
		if !ok {
			return invalid("unknown kind %s", sel.Kind)
		}
		ref := wafv1alpha1.ObjectRef{
			Group: group, Kind: sel.Kind, Name: sel.Name, Selector: sel.Selector,
		}
		if err := s.expand(ctx, r, from, ref, 0, false); err != nil {
			return err
		}
	}
	return nil
}

// Expand resolves an ordered ref list for a WAFPolicy.
// Top-level refs must be RuleSet. Nested refs may name rules.
func (r *Resolver) Expand(ctx context.Context, from Referrer, refs []wafv1alpha1.ObjectRef) (Expansion, error) {
	st := &state{seen: map[string]struct{}{}, seenID: map[int]string{}}
	for _, ref := range refs {
		if ref.Kind != wafv1alpha1.KindRuleSet {
			return Expansion{}, invalid("ruleSetRefs kind %s is not a RuleSet", ref.Kind)
		}
		if err := st.expand(ctx, r, from, ref, 0, true); err != nil {
			return Expansion{Input: st.in, Sets: st.sets, CRS: st.crs, Exclusions: st.exclusions}, err
		}
	}
	return Expansion{Input: st.in, Sets: st.sets, CRS: st.crs, Exclusions: st.exclusions}, nil
}

type state struct {
	stack      []string
	seen       map[string]struct{}
	seenID     map[int]string
	seenCrowd  map[uint32]string
	count      int
	in         compile.Input
	sets       []SetInfo
	crs        []CRSHit
	exclusions []wafv1alpha1.Exclusion
}

func (s *state) expand(ctx context.Context, r *Resolver, from Referrer, ref wafv1alpha1.ObjectRef, depth int, setOnly bool) error {
	if err := validateRef(from, ref, setOnly); err != nil {
		return err
	}
	if ref.Selector != nil {
		return s.expandSelector(ctx, r, from, ref, depth)
	}
	targetNS, err := targetNamespace(from, ref)
	if err != nil {
		return err
	}
	return s.expandOne(ctx, r, from, ref.Kind, targetNS, ref.Name, depth)
}

func (s *state) expandSelector(ctx context.Context, r *Resolver, from Referrer, ref wafv1alpha1.ObjectRef, depth int) error {
	selector, err := metav1.LabelSelectorAsSelector(ref.Selector)
	if err != nil {
		return invalid("selector: %v", err)
	}
	names, err := r.listNames(ctx, ref.Kind, from.Namespace, selector)
	if err != nil {
		return err
	}
	if len(names) == 0 {
		return &Error{Reason: ReasonSelectorEmpty, Message: fmt.Sprintf("selector matched no %s", ref.Kind)}
	}
	for _, name := range names {
		if err := s.expandOne(ctx, r, from, ref.Kind, from.Namespace, name, depth); err != nil {
			return err
		}
	}
	return nil
}

func (s *state) expandOne(ctx context.Context, r *Resolver, from Referrer, kind, namespace, name string, depth int) error {
	if s.count >= maxExpanded {
		return &Error{Reason: ReasonDepthExceeded, Message: fmt.Sprintf("expansion stopped at %d objects", maxExpanded)}
	}
	id := kind + "/" + namespace + "/" + name
	if slices.Contains(s.stack, id) {
		return &Error{Reason: ReasonCycle, Message: "reference cycle: " + strings.Join(append(append([]string{}, s.stack...), id), " -> ")}
	}
	if _, ok := s.seen[id]; ok {
		return &Error{Reason: ReasonDuplicate, Message: fmt.Sprintf("%s %s/%s is already included", kind, namespace, name)}
	}
	s.seen[id] = struct{}{}
	s.count++

	switch kind {
	case seclangv1alpha1.KindSecRule:
		obj := &seclangv1alpha1.SecRule{}
		if err := r.open(ctx, from, seclangv1alpha1.KindSecRule, namespace, name, obj); err != nil {
			return err
		}
		if !ready(obj.Status.Conditions) {
			return &Error{Reason: ReasonNotReady, Message: fmt.Sprintf("SecRule %s/%s is not Ready", namespace, name)}
		}
		if prev, ok := s.seenID[obj.Spec.Metadata.ID]; ok {
			return &Error{Reason: ReasonDuplicateID, Message: fmt.Sprintf("id %d is used by %s and %s/%s", obj.Spec.Metadata.ID, prev, namespace, name)}
		}
		s.seenID[obj.Spec.Metadata.ID] = namespace + "/" + name
		s.in.Rules = append(s.in.Rules, *obj)
		return nil
	case seclangv1alpha1.KindSecAction:
		obj := &seclangv1alpha1.SecAction{}
		if err := r.open(ctx, from, seclangv1alpha1.KindSecAction, namespace, name, obj); err != nil {
			return err
		}
		if !ready(obj.Status.Conditions) {
			return &Error{Reason: ReasonNotReady, Message: fmt.Sprintf("SecAction %s/%s is not Ready", namespace, name)}
		}
		if prev, ok := s.seenID[obj.Spec.Metadata.ID]; ok {
			return &Error{Reason: ReasonDuplicateID, Message: fmt.Sprintf("id %d is used by %s and %s/%s", obj.Spec.Metadata.ID, prev, namespace, name)}
		}
		s.seenID[obj.Spec.Metadata.ID] = namespace + "/" + name
		s.in.Actions = append(s.in.Actions, *obj)
		return nil
	case wafv1alpha1.KindInclude:
		obj := &wafv1alpha1.Include{}
		if err := r.open(ctx, from, wafv1alpha1.KindInclude, namespace, name, obj); err != nil {
			return err
		}
		if !ready(obj.Status.Conditions) {
			return &Error{Reason: ReasonNotReady, Message: fmt.Sprintf("Include %s/%s is not Ready", namespace, name)}
		}
		content, err := includeContent(ctx, r.Client, namespace, *obj)
		if err != nil {
			return &Error{Reason: ReasonNotFound, Namespace: namespace, Message: err.Error()}
		}
		s.in.Includes = append(s.in.Includes, compile.IncludeInput{Include: *obj, Content: content})
		return nil
	case wafv1alpha1.KindCRS:
		obj := &wafv1alpha1.CRS{}
		if err := r.open(ctx, from, wafv1alpha1.KindCRS, namespace, name, obj); err != nil {
			return err
		}
		s.crs = append(s.crs, CRSHit{
			Object: *obj, RuleSetNamespace: from.Namespace, RuleSetName: from.Name,
		})
		return nil
	case wafv1alpha1.KindExclusion:
		obj := &wafv1alpha1.Exclusion{}
		if err := r.open(ctx, from, wafv1alpha1.KindExclusion, namespace, name, obj); err != nil {
			return err
		}
		s.exclusions = append(s.exclusions, *obj)
		return nil
	case wafv1alpha1.KindCrowdSecCollection:
		obj := &wafv1alpha1.CrowdSecCollection{}
		if err := r.open(ctx, from, wafv1alpha1.KindCrowdSecCollection, namespace, name, obj); err != nil {
			return err
		}
		if !ready(obj.Status.Conditions) {
			return &Error{Reason: ReasonNotReady, Message: fmt.Sprintf("CrowdSecCollection %s/%s is not Ready", namespace, name)}
		}
		text, ids, err := crowdsec.Translate(obj.Spec)
		if err != nil {
			return &Error{Reason: ReasonInvalidRef, Message: fmt.Sprintf("CrowdSecCollection %s/%s: %s", namespace, name, err.Error())}
		}
		who := namespace + "/" + name
		if err := s.claimCrowdIDs(ids, who); err != nil {
			return err
		}
		s.in.CrowdSec = append(s.in.CrowdSec, compile.CrowdSecInput{
			Namespace: namespace,
			Name:      name,
			Order:     obj.Spec.Order,
			Placement: obj.Spec.Placement,
			Lines:     splitLines(text),
			IDs:       ids,
		})
		return nil
	case wafv1alpha1.KindRuleSet:
		if depth >= maxDepth {
			return &Error{Reason: ReasonDepthExceeded, Message: fmt.Sprintf("RuleSet nesting is deeper than %d", maxDepth)}
		}
		obj := &wafv1alpha1.RuleSet{}
		if err := r.open(ctx, from, wafv1alpha1.KindRuleSet, namespace, name, obj); err != nil {
			return err
		}
		s.sets = append(s.sets, SetInfo{Kind: wafv1alpha1.KindRuleSet, Namespace: namespace, Name: name, Labels: obj.Labels})
		s.stack = append(s.stack, id)
		next := Referrer{Group: wafv1alpha1.GroupName, Kind: wafv1alpha1.KindRuleSet, Namespace: namespace, Name: name}
		for _, child := range obj.Spec.RuleRefs {
			if err := s.expand(ctx, r, next, child, depth+1, false); err != nil {
				return err
			}
		}
		s.stack = s.stack[:len(s.stack)-1]
		return nil
	default:
		return invalid("unknown kind %s", kind)
	}
}

func groupForKind(kind string) (string, bool) {
	switch kind {
	case seclangv1alpha1.KindSecRule, seclangv1alpha1.KindSecAction:
		return seclangv1alpha1.GroupName, true
	case wafv1alpha1.KindRuleSet, wafv1alpha1.KindInclude, wafv1alpha1.KindCRS, wafv1alpha1.KindExclusion, wafv1alpha1.KindCrowdSecCollection:
		return wafv1alpha1.GroupName, true
	default:
		return "", false
	}
}

func validateRef(from Referrer, ref wafv1alpha1.ObjectRef, setOnly bool) error {
	want, ok := groupForKind(ref.Kind)
	if !ok || ref.Group != want {
		return invalid("group %q does not match kind %s", ref.Group, ref.Kind)
	}
	switch ref.Kind {
	case wafv1alpha1.KindRuleSet:
	case seclangv1alpha1.KindSecRule, seclangv1alpha1.KindSecAction, wafv1alpha1.KindInclude, wafv1alpha1.KindCRS, wafv1alpha1.KindExclusion, wafv1alpha1.KindCrowdSecCollection:
		if setOnly {
			return invalid("ruleSetRefs kind %s is not a RuleSet", ref.Kind)
		}
	default:
		return invalid("unknown kind %s", ref.Kind)
	}
	named := ref.Name != ""
	selected := ref.Selector != nil
	if named == selected {
		return invalid("ref sets exactly one of name or selector")
	}
	if selected {
		if from.Namespace == "" {
			return invalid("a selector needs the referrer's namespace")
		}
		if ref.Namespace != "" {
			return invalid("a selector cannot set namespace")
		}
	}
	return nil
}

func targetNamespace(from Referrer, ref wafv1alpha1.ObjectRef) (string, error) {
	if ref.Namespace != "" {
		return ref.Namespace, nil
	}
	if from.Namespace == "" {
		return "", invalid("ref to %s requires a namespace", ref.Kind)
	}
	return from.Namespace, nil
}

// open loads one object and applies wafv1alpha1.Permit. SecRule and SecAction
// have no allowedNamespaces field, so they use Same.
func (r *Resolver) open(ctx context.Context, from Referrer, kind, namespace, name string, obj client.Object) error {
	if err := get(ctx, r.Client, kind, namespace, name, obj); err != nil {
		if re, ok := err.(*Error); ok && re.Reason == ReasonNotFound {
			re.FromNamespace = from.Namespace
		}
		return err
	}
	return r.permit(ctx, from, kind, namespace, name, policyOf(obj))
}

func policyOf(obj client.Object) wafv1alpha1.AllowedNamespaces {
	switch o := obj.(type) {
	case *wafv1alpha1.RuleSet:
		return o.Spec.AllowedNamespaces
	case *wafv1alpha1.CRS:
		return o.Spec.AllowedNamespaces
	case *wafv1alpha1.Include:
		return o.Spec.AllowedNamespaces
	case *wafv1alpha1.Exclusion:
		return o.Spec.AllowedNamespaces
	case *wafv1alpha1.CrowdSecCollection:
		return o.Spec.AllowedNamespaces
	default:
		return wafv1alpha1.AllowedNamespaces{}
	}
}

// permit applies wafv1alpha1.Permit to one loaded object. Same-namespace
// references skip the namespace read. Selector reads the referrer's Namespace
// labels.
func (r *Resolver) permit(ctx context.Context, from Referrer, kind, namespace, name string, policy wafv1alpha1.AllowedNamespaces) error {
	var consumerLabels map[string]string
	if namespace != from.Namespace && policy.From == wafv1alpha1.NamespacesFromSelector {
		if err := policy.Validate(); err != nil {
			return refInvalid(kind, namespace, name, err)
		}
		ns := &corev1.Namespace{}
		if err := r.Client.Get(ctx, types.NamespacedName{Name: from.Namespace}, ns); err != nil {
			return fmt.Errorf("get namespace %s: %w", from.Namespace, err)
		}
		consumerLabels = ns.Labels
	}
	ok, err := wafv1alpha1.Permit(policy, from.Namespace, namespace, consumerLabels)
	if err != nil {
		return refInvalid(kind, namespace, name, err)
	}
	if !ok {
		return &Error{Reason: ReasonRefNotPermitted, Message: fmt.Sprintf(
			"%s %s/%s is not permitted from namespace %s", kind, namespace, name, from.Namespace)}
	}
	return nil
}

func refInvalid(kind, namespace, name string, err error) error {
	return &Error{Reason: ReasonInvalidRef, Message: fmt.Sprintf("%s %s/%s: %s", kind, namespace, name, err.Error())}
}

func (r *Resolver) listNames(ctx context.Context, kind, namespace string, selector labels.Selector) ([]string, error) {
	var names []string
	switch kind {
	case seclangv1alpha1.KindSecRule:
		var list seclangv1alpha1.SecRuleList
		if err := r.Client.List(ctx, &list, client.InNamespace(namespace)); err != nil {
			return nil, err
		}
		for _, item := range list.Items {
			if selector.Matches(labels.Set(item.Labels)) {
				names = append(names, item.Name)
			}
		}
	case seclangv1alpha1.KindSecAction:
		var list seclangv1alpha1.SecActionList
		if err := r.Client.List(ctx, &list, client.InNamespace(namespace)); err != nil {
			return nil, err
		}
		for _, item := range list.Items {
			if selector.Matches(labels.Set(item.Labels)) {
				names = append(names, item.Name)
			}
		}
	case wafv1alpha1.KindInclude:
		var list wafv1alpha1.IncludeList
		if err := r.Client.List(ctx, &list, client.InNamespace(namespace)); err != nil {
			return nil, err
		}
		for _, item := range list.Items {
			if selector.Matches(labels.Set(item.Labels)) {
				names = append(names, item.Name)
			}
		}
	case wafv1alpha1.KindCRS:
		var list wafv1alpha1.CRSList
		if err := r.Client.List(ctx, &list, client.InNamespace(namespace)); err != nil {
			return nil, err
		}
		for _, item := range list.Items {
			if selector.Matches(labels.Set(item.Labels)) {
				names = append(names, item.Name)
			}
		}
	case wafv1alpha1.KindRuleSet:
		var list wafv1alpha1.RuleSetList
		if err := r.Client.List(ctx, &list, client.InNamespace(namespace)); err != nil {
			return nil, err
		}
		for _, item := range list.Items {
			if selector.Matches(labels.Set(item.Labels)) {
				names = append(names, item.Name)
			}
		}
	case wafv1alpha1.KindExclusion:
		var list wafv1alpha1.ExclusionList
		if err := r.Client.List(ctx, &list, client.InNamespace(namespace)); err != nil {
			return nil, err
		}
		for _, item := range list.Items {
			if selector.Matches(labels.Set(item.Labels)) {
				names = append(names, item.Name)
			}
		}
	case wafv1alpha1.KindCrowdSecCollection:
		var list wafv1alpha1.CrowdSecCollectionList
		if err := r.Client.List(ctx, &list, client.InNamespace(namespace)); err != nil {
			return nil, err
		}
		for _, item := range list.Items {
			if selector.Matches(labels.Set(item.Labels)) {
				names = append(names, item.Name)
			}
		}
	default:
		return nil, invalid("kind %s cannot be selected", kind)
	}
	slices.Sort(names)
	return names, nil
}

func get(ctx context.Context, c client.Client, kind, namespace, name string, obj client.Object) error {
	err := c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, obj)
	if err == nil {
		return nil
	}
	if apierrors.IsNotFound(err) {
		where := name
		if namespace != "" {
			where = namespace + "/" + name
		}
		return &Error{
			Reason: ReasonNotFound, Namespace: namespace, Kind: kind, Name: name,
			Message: fmt.Sprintf("%s %s not found", kind, where),
		}
	}
	return err
}

func ready(conds []metav1.Condition) bool {
	return apimeta.IsStatusConditionTrue(conds, "Ready")
}

func splitLines(text string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		lines = append(lines, line)
	}
	return lines
}

func (s *state) claimCrowdIDs(ids []uint32, who string) error {
	if s.seenCrowd == nil {
		s.seenCrowd = map[uint32]string{}
	}
	for _, id := range ids {
		if prev, ok := s.seenCrowd[id]; ok {
			return &Error{Reason: ReasonDuplicateID, Message: fmt.Sprintf("id %d is used by %s and %s", id, prev, who)}
		}
		s.seenCrowd[id] = who
		if id > math.MaxInt32 {
			continue
		}
		n := int(id)
		if prev, ok := s.seenID[n]; ok {
			return &Error{Reason: ReasonDuplicateID, Message: fmt.Sprintf("id %d is used by %s and %s", id, prev, who)}
		}
		s.seenID[n] = who
	}
	return nil
}

func includeContent(ctx context.Context, c client.Client, namespace string, inc wafv1alpha1.Include) (string, error) {
	if inc.Spec.ConfigMapRef == nil {
		return "", nil
	}
	cm := &corev1.ConfigMap{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: inc.Spec.ConfigMapRef.Name}, cm); err != nil {
		return "", fmt.Errorf("include %s/%s: %w", namespace, inc.Name, err)
	}
	content, ok := cm.Data[inc.Spec.ConfigMapRef.Key]
	if !ok {
		return "", fmt.Errorf("include %s/%s: key %s not found", namespace, inc.Name, inc.Spec.ConfigMapRef.Key)
	}
	return content, nil
}
