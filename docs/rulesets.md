# RuleSet references

`RuleSet` is namespaced and lives in `waf.kubewaf.io/v1alpha1`. A set is an ordered `spec.ruleRefs` list. Each entry is `group`, `kind`, `name` or `selector`, and an optional `namespace`. There is no `apiVersion` and no version.

Allowed kinds are `RuleSet`, `SecRule`, `SecAction`, `Include`, `CRS`, `Exclusion`, and `CrowdSecCollection`. `SecRule` and `SecAction` use group `seclang.kubewaf.io`. `RuleSet`, `Include`, `CRS`, `Exclusion`, and `CrowdSecCollection` use group `waf.kubewaf.io`. Exactly one of `name` or `selector` is set. `WAFPolicy` is the only attachment and names a `RuleSet` from `ruleSetRefs`.

`WAFPolicy.spec.customRules` selects `SecRule`, `SecAction`, `Include`, `Exclusion`, and `CrowdSecCollection` in the policy namespace. `WAFPolicy.spec.ruleSetRefs` selects sets. A policy sets either list or both. `customRules` are expanded first, then `ruleSetRefs`, in list order. Selector matches are sorted by name. `customRules` stay in the WAFPolicy namespace. `ruleSetRefs` is a `RuleSet` list of at most 16.

Sets compose. `java-frontend` can name `java`, and `java` can name `base`. The resolver walks each hop with that set as the referrer.

## Namespace and selectors

A selector runs only in the namespace of the object that holds it. It cannot set `namespace`.

An empty `namespace` on a named ref means the referrer's namespace.

## allowedNamespaces

`spec.allowedNamespaces` selects which namespaces may reference the object. It follows Gateway API Listener `allowedRoutes.namespaces`.

```yaml
spec:
  allowedNamespaces:
    from: Same # Same (default) | All | Selector
    selector: {} # required when from is Selector, rejected otherwise
```

`Same` allows only the object's own namespace. `All` allows every namespace. `Selector` allows namespaces whose labels match `selector`. The object's own namespace is always allowed. `selector` is required when `from` is `Selector` and must be omitted otherwise. The CRD defaults `from` to `Same` and rejects the other shapes.

A `WAFPolicy` in namespace X may use `RuleSet` R in namespace Y when X is Y, `from` is `All`, or `from` is `Selector` and X's Namespace labels match. Anything else sets `RulesResolved` to False, reason `RefNotPermitted`, with a message that names the RuleSet. A missing object is `NotFound`. The validating webhook does not apply this check for a cross-namespace ref. It admits the WAFPolicy, so a missing object and one that `allowedNamespaces` denies are not distinguished there. The controller writes the condition, so the policy can be applied before the RuleSet or the namespace label exists, and a later label change updates the same condition.

The webhook does resolve same-namespace `ruleSetRefs`, including a nested `RuleSet`, `SecRule`, `SecAction`, `Include`, `CRS`, `Exclusion`, or `CrowdSecCollection`. `NotFound`, `NotReady`, and `SelectorEmpty` are allowed. Flux server-side dry-runs every object in a Kustomization before it stores any of them, so a `RuleSet` in that apply is `NotFound` during the dry-run. Rejecting it wedges the Kustomization and the `RuleSet` never lands. The controller sets `RulesResolved` and requeues the policy when the object, or an object it names, appears. Duplicate ids, cycles, a CRS tie, and `RefNotPermitted` are still rejected.

The check is per hop. A `WAFPolicy` that is allowed to use a `RuleSet` does not authorize that `RuleSet` to name an object in a third namespace. `RuleSet`, `CRS`, `Include`, `Exclusion`, and `CrowdSecCollection` each carry `allowedNamespaces`, and the target's field is what permits the hop. `SecRule` and `SecAction` have no field: a cross-namespace name of those kinds is `RefNotPermitted`. Share those objects by sharing the `RuleSet` that names them in their own namespace.

The controller watches `RuleSet` objects, so a changed `allowedNamespaces` requeues policies that consume them. It also watches Namespaces. A label added or removed requeues WAFPolicies, which grants access when the selector starts to match and revokes it when the selector stops.

In a multi-tenant cluster (for example Capsule), tenants may be able to set labels on their own namespaces. Select on labels tenants cannot set, such as `kubernetes.io/metadata.name`, Capsule's `capsule.clastix.io/tenant`, or labels forbidden via Capsule or Kyverno. `kubernetes.io/metadata.name` is set by the API server and cannot be spoofed. A `ReferenceGrant` that named namespaces `team-a` and `team-b` becomes:

```yaml
spec:
  allowedNamespaces:
    from: Selector
    selector:
      matchExpressions:
        - key: kubernetes.io/metadata.name
          operator: In
          values: [team-a, team-b]
```

## Failures

The walk is deterministic. A cycle, a second inclusion of the same object, a duplicate rule id, an empty selector, a depth above 8, or more than 1024 expanded objects fails the policy. `RulesResolved` is False and nothing from that pass is programmed. `RefNotPermitted` also deletes the extension policy already written for that `WAFPolicy`.
