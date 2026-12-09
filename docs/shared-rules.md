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

`ClusterRuleSet` is cluster-scoped. A Protection names it with no grant. The set itself may name `SecRule` and `SecAction` objects in `waf-security`, because only a cluster admin can write a `ClusterRuleSet` and `ReferenceGrant` cannot name a cluster-scoped referrer. Selectors are still forbidden there. The sample presets are `preset-immich` and `preset-oidc-keycloak`.

## Order

For a Protection the bundle is:

1. CRS setup and the paranoia action.
2. `Include @owasp_crs/*.conf`.
3. The built-in pseudo-header exclusion (`SecRuleUpdateTargetByTag OWASP_CRS` for `:path`, `:authority`, `:method`, and `:scheme`).
4. `ruleSetRefs`, in list order. Selector matches inside a set are sorted by name.
5. `crs.removeIds`, `crs.removeTags`, and `crs.updateTargets`.
6. `postDirectives`.
7. The phase-5 summary rule.

Presets belong in step 4, so they can exclude a CRS target after the pseudo-header line and before an app's own `postDirectives`. `customRules` stay with the other AfterCRS objects, ahead of the pseudo-header line. At most 16 `ruleSetRefs`.

An unconditional `SecAction` whose only `ctl` actions are `ruleRemoveById`, `ruleRemoveByTag`, `ruleRemoveTargetById`, or `ruleRemoveTargetByTag` is emitted as the matching `SecRuleRemove*` or `SecRuleUpdateTarget*` directive. That runs when the config is compiled, so it still skips a phase-1 CRS rule such as 921230. A `SecRule` that matches `REQUEST_FILENAME` and then runs `ctl` stays a rule: the exclusion applies only on that path, and only to rules in a later phase.

A missing target sets `RulesResolved` to `NotFound`. A cross-namespace `RuleSet` with no matching grant sets `RefNotPermitted`. The extension policy is removed when the grant is the problem. `ReferenceGrant` is watched when the cluster serves `gateway.networking.k8s.io/v1`.

`config/samples/waf/shared-rules/` is the Immich shape: baseline, the two presets, the grant, and the Protection. Rule 941120 and rule 920274 are not in the preset. The pseudo-header exclusion already keeps `:path` out of CRS. The app-specific leftover on the Protection is `crs.removeIds: [920273]`.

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
