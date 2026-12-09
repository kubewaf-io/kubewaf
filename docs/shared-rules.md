# Shared rules and the protection score

A security team can own rules in one namespace. App teams attach them from a Protection without copying SecLang.

## Who owns what

`waf-security` holds the baseline `SecRule` objects and a `RuleSet` named `baseline`. Each consuming namespace needs a `ReferenceGrant` in `waf-security`:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: ReferenceGrant
metadata:
  name: buttah-cloud-prod-baseline
  namespace: waf-security
spec:
  from:
    - group: waf.kubewaf.io
      kind: Protection
      namespace: buttah-cloud-prod
  to:
    - group: seclang.kubewaf.io
      kind: RuleSet
      name: baseline
```

The grant's `from.kind` is `Protection`. A `SecPolicy` still needs its own grant with `from.kind: SecPolicy`. One grant does not cover both.

`ClusterRuleSet` is cluster-scoped. A Protection names it with no grant. The set itself may name `SecRule`, `SecAction`, and `CRS` objects in `waf-security`, because only a cluster admin can write a `ClusterRuleSet` and `ReferenceGrant` cannot name a cluster-scoped referrer. Selectors are still forbidden there. The sample presets are `preset-immich` and `preset-oidc-keycloak`.

## Shared CRS settings

`seclang.kubewaf.io/v1alpha1` `CRS` holds the same fields as `Protection.spec.crs`: `paranoia` (`tx.blocking_paranoia_level`), optional `detectionParanoia` (`tx.detection_paranoia_level`, the level at which rules execute; it must be at least `paranoia`), anomaly thresholds, `removeIds`, `removeTags`, and `updateTargets`. A `RuleSet` or `ClusterRuleSet` names it like any other ref. The sample object is `crs-pl4-media` in `waf-security`, referenced from `preset-immich`. The Immich Protection does not set `spec.crs`.

A Protection has one CRS source. Inline `spec.crs` together with a resolved `CRS` object, or two resolved `CRS` objects, sets `RulesResolved` to `CRSConflict` and the webhook rejects the object. Inline `removeIds` are not added on top of a referenced CRS.

Where the `CRS` object sits in the RuleSet does not change the SecLang. Its setvars are the paranoia action before `Include @owasp_crs`. Its removals and target updates are emitted after that include, with the other CRS exclusions, before `postDirectives`. The score uses that effective setup, so a Protection with only a referenced CRS is scored as if those fields were inline. `paranoia` is the blocking level in the score. A higher `detectionParanoia` does not add points.

## Order

For a Protection the bundle is:

1. CRS setup and the paranoia action.
2. `Include @owasp_crs/*.conf`.
3. The built-in pseudo-header exclusion (`SecRuleUpdateTargetByTag OWASP_CRS` for `:path`, `:authority`, `:method`, and `:scheme`).
4. `ruleSetRefs`, in list order. Selector matches inside a set are sorted by name.
5. Removals and target updates from the one effective CRS source, inline or referenced.
6. `postDirectives`.
7. The phase-5 summary rule.

Presets belong in step 4, so they can exclude a CRS target after the pseudo-header line and before an app's own `postDirectives`. `customRules` stay with the other AfterCRS objects, ahead of the pseudo-header line. At most 16 `ruleSetRefs`.

An unconditional `SecAction` whose only `ctl` actions are `ruleRemoveById`, `ruleRemoveByTag`, `ruleRemoveTargetById`, or `ruleRemoveTargetByTag` is emitted as the matching `SecRuleRemove*` or `SecRuleUpdateTarget*` directive. That runs when the config is compiled, so it still skips a phase-1 CRS rule such as 921230. A `SecRule` that matches `REQUEST_FILENAME` and then runs `ctl` stays a rule: the exclusion applies only on that path, and only to rules in a later phase.

A missing target sets `RulesResolved` to `NotFound`. A cross-namespace `RuleSet` with no matching grant sets `RefNotPermitted`. The extension policy is removed when the grant is the problem. `ReferenceGrant` is watched when the cluster serves `gateway.networking.k8s.io/v1`.

`config/samples/waf/shared-rules/` is the Immich shape: baseline, `crs-pl4-media` (paranoia 4 and `removeIds: [920273]`), the two presets, the grant, and the Protection. Rule 941120 and rule 920274 are not in the preset. The pseudo-header exclusion already keeps `:path` out of CRS.

## Score

`status.score` is `{value, grade, observedGeneration}`. `value` is 0-100. `grade` is A (90-100), B (75-89), C (60-74), D (40-59), or F (below 40). `status.findings` lists the points that produced it. The operator exports `kubewaf_protection_score{namespace,protection}` on its metrics endpoint.

The weights live in `internal/score.Weights` and nowhere else.

| Posture | Points |
| --- | --- |
| Paranoia 1 / 2 / 3 / 4 | +10 / +20 / +30 / +40 |
| Blocking | +8 |
| DetectionOnly | +2 |
| Full inspection | +6 |
| RequestOnly inspection | +2 |
| Request body access | +3 |
| Response body access | +3 |
| A referenced `RuleSet` named `baseline`, or labeled `kubewaf.io/tier=baseline` | +10 once |

Removing a CRS rule costs more at a lower paranoia level. Columns are CRITICAL, ERROR, WARNING, NOTICE:

| Paranoia | CRITICAL | ERROR | WARNING | NOTICE |
| --- | --- | --- | --- | --- |
| 1 | 8 | 7 | 5 | 4 |
| 2 | 6 | 5 | 4 | 3 |
| 3 | 4 | 3 | 3 | 2 |
| 4 | 2 | 2 | 1 | 1 |

An id that is not in CRS 4.25 costs 3. The same id is counted once.

A tag-wide exclusion (`removeTags`, `SecRuleUpdateTargetByTag`, `ctl:ruleRemoveTargetByTag`, `ctl:ruleRemoveByTag`) costs 5. An exclusion of one rule id costs 2, unless it is `ctl:ruleRemoveById` or `removeIds`, which use the table above. The same ctl on a `SecRule` that matches `REQUEST_FILENAME` or `REQUEST_URI` costs 1 (path-scoped).

Blocks per 1k requests and reported false positives are not in the score yet.

```promql
topk(20, kubewaf_protection_score)
```

## Enforcing a cluster floor with Kyverno

kubeWAF does not ship a cluster policy CRD. A tenant floor is a Kyverno `ClusterPolicy` on `Protection`. This is not a chart template. Install Kyverno yourself and apply the policy.

Admission can require `spec.mode: Blocking`, inline `spec.crs.paranoia >= 2`, and refuse `spec.crs.removeIds` entries `941100`, `941110`, `942100`, `932100`, `932110`, and `930100`. The namespace selector is `projectcapsule.dev/tenant: buttah-cloud`. An omitted mode is treated as `Blocking`. An omitted `spec.crs` is not treated as paranoia 1: that Protection takes its settings from a `CRS` object, which the second policy checks. An inline paranoia below 2 is still denied.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: kubewaf-protection-floor
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: blocking-paranoia-and-floor-rules
      match:
        any:
          - resources:
              kinds:
                - waf.kubewaf.io/v1alpha1/Protection
              namespaceSelector:
                matchExpressions:
                  - key: projectcapsule.dev/tenant
                    operator: In
                    values:
                      - buttah-cloud
      validate:
        message: >-
          Protections in this tenant must set mode Blocking, crs.paranoia >= 2,
          and must not remove 941100, 941110, 942100, 932100, 932110, or 930100.
        deny:
          conditions:
            any:
              - key: "{{ request.object.spec.mode || 'Blocking' }}"
                operator: NotEquals
                value: Blocking
              - key: "{{ request.object.spec.crs.paranoia || `2` }}"
                operator: LessThan
                value: 2
              - key: "{{ request.object.spec.crs.removeIds || `[]` }}"
                operator: AnyIn
                value: [941100, 941110, 942100, 932100, 932110, 930100]
```

Optional: append the baseline `RuleSet` when it is not already listed. Delete this rule if app teams should opt in themselves. `ruleSetRefs` must already be an array; when it is absent, use `op: add` on `/spec/ruleSetRefs` with a one-element array instead of `/-`.

```yaml
    - name: append-baseline-ruleset
      match:
        any:
          - resources:
              kinds:
                - waf.kubewaf.io/v1alpha1/Protection
              namespaceSelector:
                matchExpressions:
                  - key: projectcapsule.dev/tenant
                    operator: In
                    values:
                      - buttah-cloud
      preconditions:
        all:
          - key: "{{ request.object.spec.ruleSetRefs[?name == 'baseline'] | length(@) }}"
            operator: Equals
            value: 0
      mutate:
        patchesJson6902: |-
          - op: add
            path: /spec/ruleSetRefs/-
            value:
              group: seclang.kubewaf.io
              kind: RuleSet
              name: baseline
              namespace: waf-security
```

Validate a shared `CRS` object on its own. `|| `2`` above lets a Protection with no `spec.crs` through the paranoia check.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: kubewaf-crs-floor
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: crs-paranoia-and-floor-rules
      match:
        any:
          - resources:
              kinds:
                - seclang.kubewaf.io/v1alpha1/CRS
      validate:
        message: >-
          CRS objects must set paranoia >= 2 and must not remove 941100,
          941110, 942100, 932100, 932110, or 930100.
        deny:
          conditions:
            any:
              - key: "{{ request.object.spec.paranoia || `1` }}"
                operator: LessThan
                value: 2
              - key: "{{ request.object.spec.removeIds || `[]` }}"
                operator: AnyIn
                value: [941100, 941110, 942100, 932100, 932110, 930100]
```

`status.score` is written by the controller after the object is accepted, so admission cannot enforce it. A background policy can only audit it. `validationFailureAction: Audit` with `background: true` records misses in Kyverno policy reports. It does not reject the create.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: kubewaf-score-audit
spec:
  validationFailureAction: Audit
  background: true
  rules:
    - name: score-at-least-70
      match:
        any:
          - resources:
              kinds:
                - waf.kubewaf.io/v1alpha1/Protection
              namespaceSelector:
                matchExpressions:
                  - key: projectcapsule.dev/tenant
                    operator: In
                    values:
                      - buttah-cloud
      validate:
        message: status.score.value is below 70. This is a report, not an admission deny.
        deny:
          conditions:
            all:
              - key: "{{ request.object.status.score.value || `0` }}"
                operator: LessThan
                value: 70
```
