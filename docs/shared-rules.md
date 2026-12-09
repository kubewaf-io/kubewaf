# Shared rules and the protection score

A security team can own rules in one namespace. App teams attach them from a Protection without copying SecLang.

## Who owns what

`waf-system` holds the baseline `SecRule` objects, the baseline `Exclusion` objects, a `CRS` at paranoia 2, and a `RuleSet` named `baseline`. Each consuming namespace needs a `ReferenceGrant` in `waf-system`:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: ReferenceGrant
metadata:
  name: buttah-cloud-prod-baseline
  namespace: waf-system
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

The app namespace holds its own `CRS`, `Exclusion` objects, and a `RuleSet` that names them. That hop is same-namespace, so it needs no grant. The Protection in `buttah-cloud-prod` names `baseline` in `waf-system` and `immich` in its own namespace. The grant's `to` list is only `baseline`.

Kyverno can create that grant for every tenant namespace. One ReferenceGrant per namespace keeps `from.namespace` exact. `generateExisting` covers namespaces that already exist.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: kubewaf-tenant-referencegrant
spec:
  generateExisting: true
  rules:
    - name: grant-protection-to-baseline
      match:
        any:
          - resources:
              kinds:
                - Namespace
              selector:
                matchExpressions:
                  - key: projectcapsule.dev/tenant
                    operator: Exists
      generate:
        apiVersion: gateway.networking.k8s.io/v1
        kind: ReferenceGrant
        name: "{{ request.object.metadata.name }}-baseline"
        namespace: waf-system
        synchronize: true
        data:
          spec:
            from:
              - group: waf.kubewaf.io
                kind: Protection
                namespace: "{{ request.object.metadata.name }}"
            to:
              - group: seclang.kubewaf.io
                kind: RuleSet
                name: baseline
```

Appending `from` entries onto one shared grant is the other shape. A per-namespace grant is easier to delete when the tenant namespace goes away (`synchronize: true`).

## Shared CRS settings

`seclang.kubewaf.io/v1alpha1` `CRS` holds CRS 4.25 setup variables: paranoia, anomaly thresholds and scores, allowed methods and content types, restricted extensions and headers, and the other plain `setvar` tunables. The field list, defaults, and tx names are in [crs.md](crs.md). Removals and target updates are `Exclusion` objects. A `RuleSet` names a `CRS` like any other ref.

Precedence, highest first:

1. Inline `Protection.spec.crs`.
2. A `CRS` reached through a `RuleSet` in the Protection's own namespace.
3. A `CRS` reached through a `RuleSet` in another namespace (that hop needs a ReferenceGrant).

The RuleSet that names the `CRS` decides the level. The namespace of the `CRS` object does not. The winner replaces every lower source entirely: fields are not merged, and only the winner's setvars are emitted before `Include @owasp_crs`. `CRSConflict` is reserved for two `CRS` objects that tie at the highest present level. Inline `spec.crs` does not tie with a `CRS` object; it wins.

The sample puts `baseline-crs` (paranoia 2) on `waf-system/baseline` and `immich-crs` (paranoia 4) on `buttah-cloud-prod/immich`. The Protection names both RuleSets and does not set `spec.crs`, so `immich-crs` wins and `baseline-crs` is overridden. `status.conditions` `RulesResolved` says which source won. `status.findings` has one `CRSOverridden namespace/name by winner` line per replaced object, with 0 points. If the winner's paranoia is lower than an overridden object's paranoia, that object also adds a finding worth -2 (`Weights.ParanoiaDecrease`). Raising paranoia does not cost points.

The score uses the winning setup, so a Protection with only a referenced CRS is scored as if those fields were inline. `paranoia` is the blocking level in the score. A higher `detectionParanoia` does not add points.

## Order

For a Protection the bundle is:

1. CRS setup and the paranoia action.
2. `Include @owasp_crs/*.conf`.
3. The built-in pseudo-header exclusion (`SecRuleUpdateTargetByTag OWASP_CRS` for `:path`, `:authority`, `:method`, and `:scheme`).
4. `ruleSetRefs`, in list order. Selector matches inside a set are sorted by name.
5. Unscoped `Exclusion` directives (remove or retarget), then `postDirectives`.
6. `postDirectives`.
7. The phase-5 summary rule.

Presets belong in step 4, so they can exclude a CRS target after the pseudo-header line and before an app's own `postDirectives`. `customRules` stay with the other AfterCRS objects, ahead of the pseudo-header line. At most 16 `ruleSetRefs`.

An unconditional `SecAction` whose only `ctl` actions are `ruleRemoveById`, `ruleRemoveByTag`, `ruleRemoveTargetById`, or `ruleRemoveTargetByTag` is emitted as the matching `SecRuleRemove*` or `SecRuleUpdateTarget*` directive. That runs when the config is compiled, so it still skips a phase-1 CRS rule such as 921230. A `SecRule` that matches `REQUEST_FILENAME` and then runs `ctl` stays a rule: the exclusion applies only on that path, and only to rules in a later phase.

A missing target sets `RulesResolved` to `NotFound`. A cross-namespace `RuleSet` with no matching grant sets `RefNotPermitted`. The extension policy is removed when the grant is the problem. `ReferenceGrant` is watched when the cluster serves `gateway.networking.k8s.io/v1`.

`config/samples/waf/shared-rules/` is that layout. `waf-system` holds `block-scanners`, `block-php-probes`, `session-a-cookie` (label `kubewaf.io/tier: baseline`), `baseline-crs` at paranoia 2, RuleSet `baseline`, and the ReferenceGrant. `buttah-cloud-prod` holds `immich-crs` at paranoia 4, the Immich and OIDC exclusions (label `app.kubernetes.io/name: immich`), RuleSet `immich`, and Protection `immich`. Rule 941120 and rule 920274 are not excluded. The pseudo-header exclusion already keeps `:path` out of CRS. Matched exclusions are emitted before `Include @owasp_crs` so they also cover phase-1 rules.

## Score

`status.score` is `{value, grade, observedGeneration}`. `value` is 0-100. `grade` is A (90-100), B (75-89), C (60-74), D (40-59), or F (below 40). `status.findings` lists the points that produced it. The operator exports `kubewaf_protection_score{namespace,protection}` on its metrics endpoint.

The weights live in `internal/score.Weights` and nowhere else.

The best options sum to 100: paranoia 4, Blocking, Full, both body accesses, and a baseline RuleSet.

| Posture | Points |
| --- | --- |
| Paranoia 1 / 2 / 3 / 4 | +20 / +30 / +38 / +45 |
| Blocking | +15 |
| DetectionOnly | +3 |
| Full inspection | +10 |
| RequestOnly inspection | +4 |
| Request body access | +8 |
| Response body access | +7 |
| A referenced `RuleSet` named `baseline`, or labeled `kubewaf.io/tier=baseline` | +15 once |
| `CRSOverridden` (paranoia did not decrease) | 0 |
| Winner paranoia lower than an overridden CRS | -2 per overridden object |

An empty Protection is paranoia 1, Blocking, RequestOnly, and request body access: 20+15+4+8 = 47, grade D.

Removing a CRS rule costs more at a lower paranoia level. Columns are CRITICAL, ERROR, WARNING, NOTICE. That table is the base cost of one id. `OWASP_CRS` and `paranoia-level/*` cost 12. `attack-*` and every other tag cost 8. An id that is not in CRS 4.25 costs 3. The same id is counted once. Each listed id or tag is charged on its own.

| Paranoia | CRITICAL | ERROR | WARNING | NOTICE |
| --- | --- | --- | --- | --- |
| 1 | 8 | 7 | 5 | 4 |
| 2 | 6 | 5 | 4 | 3 |
| 3 | 4 | 3 | 3 | 2 |
| 4 | 2 | 2 | 1 | 1 |

The charge is `base × scope factors`, computed in floating point and rounded half-up, with a minimum of 1. Expired exclusions are not scored.

| Scope | Factor |
| --- | --- |
| `targets` set (`collection:key`) | ×0.4 |
| `match.paths` exact | ×0.5 |
| `match.paths` prefix | ×0.6 |
| `match.paths` regex | ×0.75 |
| `match.methods` set | ×0.8 |
| no targets, path, or methods | ×1.0 |

Several paths use the loosest one (regex, then prefix, then exact). The finding states the formula, for example `exclusion buttah-cloud-prod/oidc-callback-url removes tag OWASP_CRS: 12 x target 0.4 x exact path 0.5 = 2`. An id finding also sets `ruleId`.

The same factors apply to a raw `ctl:ruleRemove*` inside a path-matching `SecRule` (exact for `streq`/`eq`, prefix for `beginsWith`, regex for `rx`) and to `ruleRemoveTargetBy*` or `SecRuleUpdateTarget*` (target-scoped). A removal whose scope cannot be inferred keeps factor 1.

Immich, from `config/samples/waf/shared-rules/immich.yaml`, plus an extra unscoped removal of 931130: posture 100, then session-a-cookie 3, args-c 5, oidc-callback-url 2, oidc-iss 2, oidc-code 2, 921230 4, 942432 1, 920273 2, 931130 6. 100−27 = 73, grade C.

Blocks per 1k requests and reported false positives are not in the score yet.

```promql
topk(20, kubewaf_protection_score)
```

## Enforcing a cluster floor with Kyverno

kubeWAF does not ship a cluster policy CRD. A tenant floor is a Kyverno `ClusterPolicy` on `Protection`. This is not a chart template. Install Kyverno yourself and apply the policy.

Admission can require `spec.mode: Blocking` and inline `spec.crs.paranoia >= 2`. The namespace selector is `projectcapsule.dev/tenant: buttah-cloud`. An omitted mode is treated as `Blocking`. An omitted `spec.crs` is not treated as paranoia 1: that Protection takes its settings from a `CRS` object, which the second policy checks. An inline paranoia below 2 is still denied. Exclusions are a separate object; the company rules for them are in [exclusions.md](exclusions.md).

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
        message: Protections in this tenant must set mode Blocking and crs.paranoia >= 2.
        deny:
          conditions:
            any:
              - key: "{{ request.object.spec.mode || 'Blocking' }}"
                operator: NotEquals
                value: Blocking
              - key: "{{ request.object.spec.crs.paranoia || `2` }}"
                operator: LessThan
                value: 2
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
              namespace: waf-system
```

Validate a `CRS` object in an app namespace. `|| `2`` above lets a Protection with no `spec.crs` through the inline check, because that Protection takes the winning `CRS` object. This policy is the floor on that object. It matches namespaces labeled `projectcapsule.dev/tenant`, so an app override cannot drop below paranoia 2. `waf-system` is not labeled, and the platform baseline stays whatever that namespace sets.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: kubewaf-crs-floor
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: app-crs-paranoia-at-least-2
      match:
        any:
          - resources:
              kinds:
                - seclang.kubewaf.io/v1alpha1/CRS
              namespaceSelector:
                matchExpressions:
                  - key: projectcapsule.dev/tenant
                    operator: Exists
      validate:
        message: CRS objects in a tenant namespace must set paranoia >= 2.
        deny:
          conditions:
            any:
              - key: "{{ request.object.spec.paranoia || `1` }}"
                operator: LessThan
                value: 2
```

The controller writes `status.score` after admission, so a policy that only reads status sees the last reconcile. `POST /v1/score` scores the Protection in the admission request, including `ruleSetRefs`, CRS precedence, and Exclusions. Enforce uses that response. A background Audit policy on `status.score.value` catches drift after admission. See [score.md](score.md).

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
