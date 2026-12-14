# kubewaf

This chart installs the `seclang.kubewaf.io/v1alpha1` operator (`cmd/operator`). It is a clean replacement for the 0.1.x chart, not an upgrade of it.

`secrules.seclang.kubewaf.io` and `secactions.seclang.kubewaf.io` cannot serve v1beta1 and v1alpha1 without a conversion webhook. This release does not ship one. The 0.1.x chart and this chart must not be installed together.

## Hard upgrade

1. Uninstall the 0.1.x release: `helm uninstall kubewaf -n kubewaf-system`.
2. Delete the v1beta1 CRDs: `secrules`, `secactions`, `secruleidpools`, `phraselists`, `iplists` in `seclang.kubewaf.io`, and `wafs`, `rulesets` in `waf.kubewaf.io`.
3. Delete any objects of those kinds. They are not converted.
4. Install this chart. The platform team applies `config/samples/envoygateway/platform-envoyproxy.yaml` and points the Gateway `spec.infrastructure.parametersRef` at that `EnvoyProxy` before this chart is expected to program filters.

Upgrading an install of this chart does not update CRDs. Apply them before the new operator starts:

```bash
helm show crds oci://ghcr.io/kubewaf-io/charts/kubewaf --version 0.2.0-beta.2 \
  | kubectl apply --server-side --force-conflicts -f -
```

The image repository is `ghcr.io/kubewaf-io/kubewaf`. An empty `image.tag` uses `Chart.appVersion` (`0.2.0-beta.2`). Preview builds use chart `0.0.0-<12-char sha>` and image tag `sha-<12-char sha>`.

This chart does not set a Composer image, an init-container command, or a module delivery method. Those belong to the platform `EnvoyProxy`. The image must be built with the Coraza tag `coraza.disabled_operators.inspectFile`. Coraza v3.8.1 honors that tag on `inspectFile` and has no build tag for `setenv`, so the kubeWAF API reject is the control for `setenv`. The Tetrate `built-on-envoy` composer image does not document the tag. Ask Tetrate to add it, or publish a composer image under `ghcr.io/kubewaf-io` and pin it on the platform `EnvoyProxy`. CI checks the tag with `go test -tags coraza.disabled_operators.inspectFile`. That test does not load the image Envoy runs.

Values that exist: `image`, `replicaCount`, `proxyNamespace` (default `envoy-gateway-system`), `proxyRBAC.enabled` (default `false`), `podSecurityContext`, `securityContext`, `webhooks.enabled`, `leaderElection.enabled`, `metrics.enabled`, `metrics.clientNamespace`, `exclusion.protectedRules`, `score.enabled`.

The Deployment runs `/operator` from `cmd/operator`. It does not listen on 18001, 18002, or 5005.

Rules are inline in the EnvoyExtensionPolicy `directives` list, so a rule edit is an xDS update and does not need a ConfigMap mount. `@pmFromFile` and `@ipMatchFromFile` bodies are still written to ConfigMap `kubewaf-seclang` in `proxyNamespace`, and that is the only reason to mount it. `Programmed` follows the EnvoyExtensionPolicy status. The chart does not grant `pods/log` and does not run a projection agent.

The operator Deployment meets the restricted Pod Security profile by default (`runAsNonRoot`, `seccompProfile: RuntimeDefault`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `readOnlyRootFilesystem: true`). `/tmp` is an emptyDir so the process can write temporary files. Override `podSecurityContext` and `securityContext` to change that.

`spec.logging.level` is `Normal` or `Debug`. `Normal` emits `SecDebugLogLevel 0`, which hides CRS collection-miss warnings. A phase-5 rule, id 980100, logs one JSON block summary (`schema` `v2`, including per-paranoia scores and matched rule ids). `spec.logging.matchedValues` is off by default; set it to also log matched bytes. See `docs/troubleshooting-blocks.md`.

`proxyRBAC.enabled` is false. The chart then installs into any namespace, including one on a cluster that has no `envoy-gateway-system`. The Role it would create grants `configmaps` get, list, watch, create, update, patch, and delete in `proxyNamespace` only. `internal/provider/envoygateway/provider.go` `writeConfigMap` uses those verbs when a bundle has data files; a bundle with no files does not create the ConfigMap. Cluster-wide configmap access stays get, list, and watch. Turn `proxyRBAC.enabled` on after Envoy Gateway has created `proxyNamespace` and a policy uses `@pmFromFile` or `@ipMatchFromFile`.

The CRDs are `SecRule` and `SecAction` (`seclang.kubewaf.io/v1alpha1`) and `Include` (short name `inc`), `RuleSet` (`rs`), `CRS` (`crsc`), `Exclusion` (`excl`), `CrowdSecCollection` (`csc`), and `WAFPolicy` (`wafp`) in `waf.kubewaf.io/v1alpha1`. `CrowdSecCollection` inlines a CrowdSec v1.8.3 collection and its AppSec rules. `rules[]` is translated with CrowdSec `pkg/appsec/appsec_rule`. A RuleSet names it. See `docs/crowdsec.md`. There is no `SecLangPolicy`, `ClusterRuleSet`, or `ClusterWAFPolicy`. There is no conversion webhook. Delete objects that used the previous apiVersions and apply them again. `SecRule` and `SecAction` keep `seclang.kubewaf.io/v1alpha1`.

`WAFPolicy` is the only attachment and always includes the embedded CRS. Paranoia and the other CRS 4.25 setup fields are a `CRS` object reached through `ruleSetRefs`. Precedence is a `CRS` named by a RuleSet in the WAFPolicy namespace, then a `CRS` named by a RuleSet in another namespace. Two objects at the winning level are `CRSConflict`. A replaced object is a `CRSOverridden` finding. With no `CRS` object, paranoia is 1 and the other setup fields stay at the CRS defaults. Removals are `Exclusion` objects. `exclusion.protectedRules` lists rule ids or ranges an Exclusion cannot remove. A sample is `config/samples/waf/wafpolicy-edge.yaml`. The extension policy name is `kubewaf-p-<name>`. A `rateLimit` entry creates a local Envoy Gateway `BackendTrafficPolicy` named `kubewaf-ratelimit-<wafpolicy>-<name>`. Two WAFPolicies cannot target the same Gateway or HTTPRoute.

A spec change is compiled and written into that policy's inline `directives`. Envoy Gateway pushes the policy over xDS. The operator does not speak xDS.

`score.enabled` (default false) serves `POST /v1/score` on `score.port` (8090) when set. The Service name is `<fullname>-score`. The body is a WAFPolicy, `{"object": ...}`, `{"request.object": ...}`, or an AdmissionReview. The response is `{value, grade, findings}`. An unresolvable ref is HTTP 200 with an `error` field. Callers send a bearer token for a subject that can get WAFPolicies in the object namespace. The chart serves the port with TLS when the listener is on. The NetworkPolicy is always rendered. Health probes come from the release namespace, the webhook from `webhooks.clientNamespace`, metrics only from `metrics.clientNamespace` when that is set, and the score port from `score.clientNamespace` (default `kyverno`) when the listener is on. See `docs/score.md`.

## Values

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| affinity | object | `{}` |  |
| exclusion.protectedRules | list | `["949110","959100","980000-980999","901000-901999"]` | Rule ids or ranges an Exclusion cannot remove. Entries are N or N-M. |
| fullnameOverride | string | `""` |  |
| image.pullPolicy | string | `"IfNotPresent"` |  |
| image.repository | string | `"ghcr.io/kubewaf-io/kubewaf"` |  |
| image.tag | string | `""` |  |
| imagePullSecrets | list | `[]` |  |
| leaderElection.enabled | bool | `true` |  |
| metrics.clientNamespace | string | `""` | Namespace allowed to scrape :8080. Empty leaves the port closed. |
| metrics.enabled | bool | `true` |  |
| nameOverride | string | `""` |  |
| nodeSelector | object | `{}` |  |
| podAnnotations | object | `{}` |  |
| podLabels | object | `{}` |  |
| podSecurityContext | object | `{"fsGroup":65532,"runAsGroup":65532,"runAsNonRoot":true,"runAsUser":65532,"seccompProfile":{"type":"RuntimeDefault"}}` | Pod securityContext. Defaults meet Pod Security restricted. |
| proxyNamespace | string | `"envoy-gateway-system"` | Namespace where the platform runs Envoy. Data-file bodies, when a policy uses them, are written to ConfigMap kubewaf-seclang here. This chart does not create the namespace and does not choose a Composer image. That image must be built with coraza.disabled_operators.inspectFile. Coraza v3.8.1 has no build tag for setenv; the API reject is the control for it. |
| proxyRBAC.enabled | bool | `false` | Create the proxy-namespace Role and RoleBinding. Enable only after proxyNamespace exists and a policy uses @pmFromFile or @ipMatchFromFile. |
| replicaCount | int | `1` |  |
| resources.limits.cpu | string | `"1"` |  |
| resources.limits.memory | string | `"512Mi"` |  |
| resources.requests.cpu | string | `"100m"` |  |
| resources.requests.memory | string | `"128Mi"` |  |
| score | object | `{"clientNamespace":"kyverno","enabled":false,"port":8090}` | POST /v1/score for a Kyverno apiCall. Off unless enabled. The Service is <fullname>-score. |
| score.clientNamespace | string | `"kyverno"` | Namespace allowed to call the score port. Kubernetes labels this automatically. |
| score.port | int | `8090` | Container and Service port. |
| securityContext | object | `{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"readOnlyRootFilesystem":true}` | Container securityContext. Defaults meet Pod Security restricted. |
| serviceAccount.create | bool | `true` |  |
| serviceAccount.name | string | `""` |  |
| tolerations | list | `[]` |  |
| webhooks.clientNamespace | string | `"kube-system"` | Namespace allowed to call the webhook port. Empty leaves it closed. |
| webhooks.enabled | bool | `true` |  |
| webhooks.failurePolicy | string | `"Fail"` |  |
