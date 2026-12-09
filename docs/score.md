# Admission score

`POST /v1/score` scores a WAFPolicy without creating it. The operator resolves `ruleSetRefs`, CRS precedence, Exclusions, and custom rules with the same cached client and the same `allowedNamespaces` check the controller uses (`wafv1alpha1.Permit`), then calls `internal/score`. It does not write `status.score` and it does not update the `kubewaf_wafpolicy_score` gauge.

The chart leaves the listener off. Set `score.enabled` to bind `<release>-score` (for a release named `kubewaf` in `kubewaf-system`, `kubewaf-score.kubewaf-system.svc:8090`). The process listens only when `--score-bind-address` is set. An empty flag does not bind a port.

When the listener is on, every request needs `Authorization: Bearer`. The operator reviews the token and allows the call only when that user can get WAFPolicies in the object's namespace. The lookup then uses the operator identity. Cross-namespace names resolve the same way they do in the controller: the target's `allowedNamespaces` must permit the referrer. A missing or rejected token returns `denied` and no score. The chart adds token review and access review only when `score.enabled` is true.

When the listener is on, the chart terminates TLS with a certificate it generates, the same way it does for the webhook. Kyverno `apiCall.service` must use `https` and set `caBundle` to that certificate's CA. The NetworkPolicy allows the score port from the namespace whose `kubernetes.io/metadata.name` label equals `score.clientNamespace` (default `kyverno`). Health probes are limited to the release namespace. The webhook port is limited to `webhooks.clientNamespace` (default `kube-system`). Metrics stay closed unless `metrics.clientNamespace` is set. The handler reads the objects the submitted policy names. A cross-namespace ref is included only when `allowedNamespaces` permits it.

## Request

`Content-Type: application/json`. Send `Authorization: Bearer <token>` for a subject that can get WAFPolicies in the object's namespace. Any of these bodies is accepted:

- a WAFPolicy
- `{"object": <WAFPolicy>}`
- `{"request.object": <WAFPolicy>}`
- an AdmissionReview whose `request.object` is a WAFPolicy

`metadata.namespace` is required. The WAFPolicy does not have to exist in the cluster.

## Response

HTTP 200:

```json
{"value": 47, "grade": "D", "findings": []}
```

`value` is 0-100. Grades are A 90-100, B 75-89, C 60-74, D 40-59, F below 40. An empty spec is 47. A perfect spec is 100. The numbers match [shared-rules.md](shared-rules.md).

A ref that cannot be resolved, including a missing RuleSet or a cross-namespace name that `allowedNamespaces` does not permit, is also HTTP 200. `value` and `grade` are omitted and `error` is set. The error names the RuleSet and uses reason `RefNotPermitted` when the object exists and the namespace is not allowed. That is not an HTTP 500. A body that is not JSON is HTTP 400.

## Kyverno

Enforce runs at admission and sees the object being submitted. It does not see a score the controller has not written yet. The sample denies CREATE, and UPDATE when `spec` changes, if `error` is set or `value` is below 60. DELETE and status updates are skipped.

Audit runs in the background on objects already stored. It reads `status.score.value`. A WAFPolicy can pass admission and later drift, for example because a shared RuleSet changed. Audit records that. It does not reject the request.

Samples:

- `config/samples/kyverno/enforce-score.yaml`
- `config/samples/kyverno/audit-score.yaml`

Replace the host in the Enforce sample if the release name or namespace is not `kubewaf` / `kubewaf-system`.
