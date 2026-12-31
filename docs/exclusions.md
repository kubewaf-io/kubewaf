# Exclusions

An `Exclusion` removes a CRS rule or drops one variable from it. Teams that should not write `SecRule` or `SecAction` objects can still be granted `crs` and `exclusions`. A `RuleSet` names an `Exclusion` the same way it names a `SecRule`. A `WAFPolicy` can also select one in its own namespace with `customRules`. Sharing that RuleSet with another namespace is `spec.allowedNamespaces` on the RuleSet. An Exclusion in another namespace is allowed only when that Exclusion's own `allowedNamespaces` permits the RuleSet's namespace.

`spec.rules` is ids or tags, not both. `spec.targets` are `collection:key` values such as `ARGS:c` or `REQUEST_COOKIES:Session-A`. An empty target list removes the whole rule. A bare collection such as `ARGS` is rejected. `spec.reason` is required. `spec.expiresAt` drops the exclusion from the bundle after that time; status condition `Expired` becomes True and the controller requeues at `expiresAt`.

`match.paths[].prefix` matches that path and its children. `/api` matches `/api` and `/api/v2`, and does not match `/apiv2`. A prefix that already ends in `/` matches only under that directory. `/` matches every path.

`match.methods` is the request method. Besides `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`, `TRACE`, and `CONNECT`, CardDAV and CalDAV methods are allowed: `PROPFIND`, `PROPPATCH`, `MKCOL`, `COPY`, `MOVE`, `LOCK`, `UNLOCK`, `REPORT`, and `MKCALENDAR`. `ACL` (RFC 3744), `SEARCH` (RFC 5323), and `QUERY` (RFC 10008) are allowed too. An empty list does not filter on method.

`WAFPolicy.spec.requestBodyAccessExceptions` reuses that match. Each entry needs a `reason` and a `match` with at least one path or method. While `requestBodyAccess` is true, the compiler emits one phase-1 `SecRule` per entry, ids `988000` plus the list index, with `ctl:requestBodyAccess=off`, before `Include @owasp_crs`. User `SecRule` and `SecAction` objects still cannot set `ctl:requestBodyAccess=Off` or `ctl:requestBodyLimit`. When `requestBodyAccess` is false, the list is a no-op.

Without `spec.match`, the compiler emits `SecRuleUpdateTargetById`, `SecRuleUpdateTargetByTag`, `SecRuleRemoveById`, or `SecRuleRemoveByTag` after `Include @owasp_crs`. With `spec.match`, it emits one phase-1 `SecRule` before that include, using `ctl:ruleRemoveTargetById`, `ctl:ruleRemoveTargetByTag`, `ctl:ruleRemoveById`, or `ctl:ruleRemoveByTag`. The rule id is `989000` plus a hash of namespace and name, in a span of 10000. That placement matches the CRS REQUEST-900 pattern, so the ctl also runs before phase-1 CRS rules such as 920274.

These ids cannot be excluded: 949110, 959100, 980000-980999, and 901000-901999. The chart value `exclusion.protectedRules` changes the list and the operator flag `--protected-rules` reads it.

The score multiplies a base (the CRS id table, 12 for `OWASP_CRS` and `paranoia-level/*`, 8 for `attack-*` and other tags) by how narrow the exclusion is. Targets, an exact or prefix path, and a method list each reduce the charge. The finding shows the formula. Expired exclusions are not scored. The full table is in [shared-rules.md](shared-rules.md).

## Enforcing company rules with Kyverno

kubeWAF does not ship these policies. They are examples for a cluster that already runs Kyverno. Nothing in the chart installs them.

Removal must name a path. Forbidden ids stay out. Without the label `security.kubewaf.io/approved=true`, only paranoia level 3 and 4 rules may be named (this example lists the PL1 and PL2 ids the company cares about; extend the list). A path of `/` or `.*` is rejected. `expiresAt` is required and at most 90 days out. A namespace may hold at most 32 exclusions.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: kubewaf-exclusion-floor
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: removal-needs-a-path
      match:
        any:
          - resources:
              kinds: [waf.kubewaf.io/v1alpha1/Exclusion]
      validate:
        message: A whole-rule removal must set match.paths.
        deny:
          conditions:
            all:
              - key: "{{ request.object.spec.targets || `[]` | length(@) }}"
                operator: Equals
                value: 0
              - key: "{{ request.object.spec.match.paths || `[]` | length(@) }}"
                operator: Equals
                value: 0
    - name: forbidden-rule-ids
      match:
        any:
          - resources:
              kinds: [waf.kubewaf.io/v1alpha1/Exclusion]
      validate:
        message: These rule ids cannot be excluded.
        deny:
          conditions:
            any:
              - key: "{{ request.object.spec.rules.ids || `[]` }}"
                operator: AnyIn
                value: [941100, 941110, 942100, 932100, 932110, 930100]
    - name: low-paranoia-needs-approval
      match:
        any:
          - resources:
              kinds: [waf.kubewaf.io/v1alpha1/Exclusion]
              selector:
                matchExpressions:
                  - key: security.kubewaf.io/approved
                    operator: DoesNotExist
      validate:
        message: Without security.kubewaf.io/approved, only PL3 and PL4 rules may be excluded.
        deny:
          conditions:
            any:
              - key: "{{ request.object.spec.rules.ids || `[]` }}"
                operator: AnyIn
                value: [920100, 920220, 941110, 942100]
    - name: path-is-not-the-whole-site
      match:
        any:
          - resources:
              kinds: [waf.kubewaf.io/v1alpha1/Exclusion]
      validate:
        message: match.paths must not be / or .* .
        foreach:
          - list: "request.object.spec.match.paths || `[]`"
            deny:
              conditions:
                any:
                  - key: "{{ element.exact || element.prefix || '' }}"
                    operator: Equals
                    value: /
                  - key: "{{ element.regex || '' }}"
                    operator: Equals
                    value: .*
    - name: expiry-within-90-days
      match:
        any:
          - resources:
              kinds: [waf.kubewaf.io/v1alpha1/Exclusion]
      validate:
        message: expiresAt is required and must be within 90 days.
        deny:
          conditions:
            any:
              - key: "{{ request.object.spec.expiresAt || '' }}"
                operator: Equals
                value: ""
              - key: "{{ time_since('', '{{ request.object.spec.expiresAt }}', '2h') }}"
                operator: GreaterThan
                value: 0h
    - name: at-most-32-per-namespace
      match:
        any:
          - resources:
              kinds: [waf.kubewaf.io/v1alpha1/Exclusion]
      validate:
        message: A namespace may have at most 32 exclusions.
        deny:
          conditions:
            any:
              - key: "{{ existing }}"
                operator: GreaterThan
                value: 31
      context:
        - name: existing
          apiCall:
            urlPath: "/apis/waf.kubewaf.io/v1alpha1/namespaces/{{ request.namespace }}/exclusions"
            jmesPath: "items[?metadata.name != '{{ request.object.metadata.name }}'] | length(@)"
```

The expiry rule above is the shape. Kyverno's time functions differ by version; the intent is `expiresAt` set and not more than 90 days ahead. The count rule needs a Kyverno API call permission for `exclusions`. Adjust both to the Kyverno version the cluster runs. `status.score` stays audit-only, as described in [shared-rules.md](shared-rules.md).
