# Admission score

`POST /v1/score` scores a Protection without creating it. The operator resolves `ruleSetRefs`, CRS precedence, Exclusions, custom rules, and ReferenceGrants with the same cached client the controller uses, then calls `internal/score`. It does not write `status.score` and it does not update the `kubewaf_protection_score` gauge.

The chart turns this on by default. The Service is `<release>-score` (for a release named `kubewaf` in `kubewaf-system`, `kubewaf-score.kubewaf-system.svc:8090`). The process listens only when `--score-bind-address` is set. An empty flag, the default outside the chart, does not bind a port.

The listener is plain HTTP. Kyverno `apiCall.service` can send a `caBundle` when the call is HTTPS. This chart does not terminate TLS on the score port. The NetworkPolicy allows that port from the namespace whose `kubernetes.io/metadata.name` label equals `score.clientNamespace` (default `kyverno`). Health, metrics, and the webhook stay reachable because a policy that selects the pod would otherwise deny them.

The endpoint uses the operator ServiceAccount. The chart Role already grants get, list, and watch on `secrules`, `secactions`, `includes`, `rulesets`, `crs`, `exclusions`, and `referencegrants`. No extra Role is added.

## Request

`Content-Type: application/json`. Any of these bodies is accepted:

- a Protection
- `{"object": <Protection>}`
- `{"request.object": <Protection>}`
- an AdmissionReview whose `request.object` is a Protection

`metadata.namespace` is required. The Protection does not have to exist in the cluster.

## Response

HTTP 200:

```json
{"value": 47, "grade": "D", "findings": []}
```

`value` is 0-100. Grades are A 90-100, B 75-89, C 60-74, D 40-59, F below 40. An empty spec is 47. A perfect spec is 100. The numbers match [shared-rules.md](shared-rules.md).

A ref that cannot be resolved, including a missing RuleSet or a cross-namespace name without a ReferenceGrant, is also HTTP 200. `value` and `grade` are omitted and `error` is set. That is not an HTTP 500. A body that is not JSON is HTTP 400.

## Kyverno

Enforce runs at admission and sees the object being submitted. It does not see a score the controller has not written yet. The sample denies CREATE, and UPDATE when `spec` changes, if `error` is set or `value` is below 60. DELETE and status updates are skipped.

Audit runs in the background on objects already stored. It reads `status.score.value`. A Protection can pass admission and later drift, for example because a shared RuleSet changed. Audit records that. It does not reject the request.

Samples:

- `config/samples/kyverno/enforce-score.yaml`
- `config/samples/kyverno/audit-score.yaml`

Replace the host in the Enforce sample if the release name or namespace is not `kubewaf` / `kubewaf-system`.
