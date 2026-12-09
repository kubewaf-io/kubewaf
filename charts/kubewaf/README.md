# kubewaf

This chart installs the `seclang.kubewaf.io/v1alpha1` operator (`cmd/operator`). It is a clean replacement for the 0.1.x chart, not an upgrade of it.

`secrules.seclang.kubewaf.io` and `secactions.seclang.kubewaf.io` cannot serve v1beta1 and v1alpha1 without a conversion webhook. This release does not ship one. The 0.1.x chart and this chart must not be installed together.

## Hard upgrade

1. Uninstall the 0.1.x release: `helm uninstall kubewaf -n kubewaf-system`.
2. Delete the v1beta1 CRDs: `secrules`, `secactions`, `secruleidpools`, `phraselists`, `iplists` in `seclang.kubewaf.io`, and `wafs`, `rulesets` in `waf.kubewaf.io`.
3. Delete any objects of those kinds. They are not converted.
4. Install this chart. The platform team applies `config/samples/envoygateway/platform-envoyproxy.yaml` and points the Gateway `spec.infrastructure.parametersRef` at that `EnvoyProxy` before this chart is expected to program filters.

This chart does not set a Composer image, an init-container command, or a module delivery method. Those belong to the platform `EnvoyProxy`.

Values that exist: `image`, `replicaCount`, `proxyNamespace` (default `envoy-gateway-system`), `proxyRBAC.enabled` (default `false`), `podSecurityContext`, `securityContext`, `webhooks.enabled`, `leaderElection.enabled`, `metrics.enabled`.

The Deployment runs `/operator` from `cmd/operator`. It does not listen on 18001, 18002, or 5005.

Rules are inline in the EnvoyExtensionPolicy `directives` list, so a rule edit is an xDS update and does not need a ConfigMap mount. `@pmFromFile` and `@ipMatchFromFile` bodies are still written to ConfigMap `kubewaf-seclang` in `proxyNamespace`, and that is the only reason to mount it. `Programmed` follows the EnvoyExtensionPolicy status. The chart does not grant `pods/log` and does not run a projection agent.

The operator Deployment meets the restricted Pod Security profile by default (`runAsNonRoot`, `seccompProfile: RuntimeDefault`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `readOnlyRootFilesystem: true`). `/tmp` is an emptyDir so the process can write temporary files. Override `podSecurityContext` and `securityContext` to change that.

`spec.logging.level` is `Normal` or `Debug`. `Normal` emits `SecDebugLogLevel 0`, which hides CRS collection-miss warnings. A phase-5 rule, id 980100, logs one JSON block summary (`schema` `v2`, including per-paranoia scores and matched rule ids). `spec.logging.matchedValues` also logs matched bytes. See `docs/troubleshooting-blocks.md`.

`proxyRBAC.enabled` is false. The chart then installs into any namespace, including one on a cluster that has no `envoy-gateway-system`. The Role it would create grants `configmaps` get, list, watch, create, update, patch, and delete in `proxyNamespace` only. `internal/provider/envoygateway/provider.go` `writeConfigMap` uses those verbs when a bundle has data files; a bundle with no files does not create the ConfigMap. Cluster-wide configmap access stays get, list, and watch. Turn `proxyRBAC.enabled` on after Envoy Gateway has created `proxyNamespace` and a policy uses `@pmFromFile` or `@ipMatchFromFile`.

`Protection` (`waf.kubewaf.io/v1alpha1`) is the higher-level attachment. It always includes the embedded CRS, emits paranoia and exclusion directives, and can select existing SecRule objects. It does not create those objects. A sample is `config/samples/waf/protection-edge.yaml`. The extension policy name is `kubewaf-p-<name>`. A `rateLimit` entry creates a local Envoy Gateway `BackendTrafficPolicy` named `kubewaf-ratelimit-<protection>-<name>`. A Protection and a SecPolicy cannot target the same Gateway or HTTPRoute.

## Values

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| affinity | object | `{}` |  |
| fullnameOverride | string | `""` |  |
| image.pullPolicy | string | `"IfNotPresent"` |  |
| image.repository | string | `"ghcr.io/kubewaf-io/kubewaf"` |  |
| image.tag | string | `""` |  |
| imagePullSecrets | list | `[]` |  |
| leaderElection.enabled | bool | `true` |  |
| metrics.enabled | bool | `true` |  |
| nameOverride | string | `""` |  |
| nodeSelector | object | `{}` |  |
| podAnnotations | object | `{}` |  |
| podLabels | object | `{}` |  |
| podSecurityContext | object | `{"fsGroup":65532,"runAsGroup":65532,"runAsNonRoot":true,"runAsUser":65532,"seccompProfile":{"type":"RuntimeDefault"}}` | Pod securityContext. Defaults meet Pod Security restricted. |
| proxyNamespace | string | `"envoy-gateway-system"` | Namespace where the platform runs Envoy. Data-file bodies, when a policy uses them, are written to ConfigMap kubewaf-seclang here. This chart does not create the namespace and does not choose a Composer image. |
| proxyRBAC.enabled | bool | `false` | Create the proxy-namespace Role and RoleBinding. Enable only after proxyNamespace exists and a policy uses @pmFromFile or @ipMatchFromFile. |
| replicaCount | int | `1` |  |
| resources | object | `{}` |  |
| securityContext | object | `{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"readOnlyRootFilesystem":true}` | Container securityContext. Defaults meet Pod Security restricted. |
| serviceAccount.create | bool | `true` |  |
| serviceAccount.name | string | `""` |  |
| tolerations | list | `[]` |  |
| webhooks.enabled | bool | `true` |  |
| webhooks.failurePolicy | string | `"Fail"` |  |

