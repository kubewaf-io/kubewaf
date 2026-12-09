# kubeWAF

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Go](https://img.shields.io/badge/Go-1.26-blue)](https://go.dev/)

Kubernetes operator that compiles `SecRule`, `SecAction`, `Include`, `RuleSet`, `CRS`, and `Exclusion` objects into SecLang and attaches them to Envoy Gateway with a dynamic module.

`WAFPolicy` (`waf.kubewaf.io/v1alpha1`, short name `wafp`) is the only attachment. It always includes the embedded CRS. `SecRule` and `SecAction` stay in `seclang.kubewaf.io/v1alpha1`. `Include`, `RuleSet`, `CRS`, and `Exclusion` are in `waf.kubewaf.io/v1alpha1` next to `WAFPolicy`.

The platform team owns the Envoy proxy. kubeWAF does not install Composer, patch `EnvoyProxy`, or patch `Gateway.spec.infrastructure.parametersRef`. It writes one `EnvoyExtensionPolicy` per `WAFPolicy`, with the SecLang inline in the filter `directives`. Data files for `@pmFromFile` still go in ConfigMap `kubewaf-seclang`.

This is a breaking replacement of the 0.1.x / `v1beta1` operator. There is no conversion webhook.

## Install

1. Install [Envoy Gateway v1.10](https://gateway.envoyproxy.io/).
2. Apply the platform `EnvoyProxy` and point the Gateway at it. The sample is `config/samples/envoygateway/platform-envoyproxy.yaml`. It registers `composer` from `ghcr.io/tetratelabs/built-on-envoy/composer:0.13.0` (copied by an init container that has `cp`) and sets `GODEBUG=cgocheck=0` and `doNotClose: true`. Mount ConfigMap `kubewaf-seclang` at `/etc/kubewaf/seclang` only when a policy uses `@pmFromFile` or `@ipMatchFromFile`. The composer image must be built with the Coraza tag `coraza.disabled_operators.inspectFile` (Coraza v3.8.1 honors that tag on `inspectFile`). `setenv` has no Coraza build tag in v3.8.1, so the kubeWAF API reject is the control for it. The published Tetrate image does not document that tag. Ask Tetrate to build `built-on-envoy` with it, or publish a composer image under `ghcr.io/kubewaf-io` and pin that image in the platform `EnvoyProxy`. This repo's CI compiles the operator, not the composer module, and runs `go test -tags coraza.disabled_operators.inspectFile` to check the tag against Coraza v3.8.1. That does not load the image Envoy runs.
3. Install this chart:

```bash
helm install kubewaf oci://ghcr.io/kubewaf-io/charts/kubewaf --version 0.2.0-alpha.1 -n kubewaf-system --create-namespace
```

A checkout can use `helm install kubewaf charts/kubewaf -n kubewaf-system --create-namespace` instead. The image is `ghcr.io/kubewaf-io/kubewaf`. Preview builds publish `oci://ghcr.io/kubewaf-io/charts/kubewaf` at `0.0.0-<12-char sha>` and `ghcr.io/kubewaf-io/kubewaf:sha-<12-char sha>`.

Upgrading this chart replaces CRDs before the new operator starts. Helm does not upgrade CRDs on `helm upgrade`:

```bash
helm show crds oci://ghcr.io/kubewaf-io/charts/kubewaf --version 0.2.0-alpha.1 \
  | kubectl apply --server-side --force-conflicts -f -
```

The Deployment runs `cmd/operator` as `/operator`. Metrics are on 8080 and health probes on 8081. It does not listen on 18001, 18002, or 5005. The pod meets the restricted Pod Security profile (`runAsNonRoot`, `runAsUser` 65532, `seccompProfile: RuntimeDefault`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `readOnlyRootFilesystem: true`). `/tmp` is an emptyDir. `proxyRBAC.enabled` defaults to false, so the chart does not create a Role in `envoy-gateway-system`. Cluster-wide configmap access is get, list, and watch. Turn `proxyRBAC.enabled` on only after that namespace exists and a policy uses `@pmFromFile` or `@ipMatchFromFile`.

### Hard upgrade from 0.1.x

`secrules.seclang.kubewaf.io` and `secactions.seclang.kubewaf.io` cannot serve v1beta1 and v1alpha1 together.

1. Save `kubectl get secrules,secactions -A -o yaml`. On v1beta1 the rendered text is `status.secRuleString`.
2. `helm uninstall` the 0.1.x release.
3. Delete CRDs `secrules`, `secactions`, `phraselists`, `iplists`, `secruleidpools` (`seclang.kubewaf.io`) and `rulesets`, `wafs` (`waf.kubewaf.io`).
4. Delete objects of those kinds. They are not converted.
5. Install this chart and re-author rules as v1alpha1. `PhraseList`, `IPList`, `SecRuleIDPool`, `WAF`, and the Wasm / ECDS / extension-server ports are gone. The current kinds are `SecRule` and `SecAction` (`seclang.kubewaf.io/v1alpha1`) and `Include`, `RuleSet`, `CRS`, `Exclusion`, and `WAFPolicy` (`waf.kubewaf.io/v1alpha1`). `SecLangPolicy`, `ClusterWAFPolicy`, and `ClusterRuleSet` are not part of this API. There is no conversion webhook: delete objects that used the old apiVersions and apply them again. `SecRule` and `SecAction` keep `seclang.kubewaf.io/v1alpha1`.

## Attach a rule

`config/samples/seclang/block-sqlmap.yaml` denies `User-Agent` values that contain `sqlmap`:

```yaml
apiVersion: seclang.kubewaf.io/v1alpha1
kind: SecRule
metadata:
  name: block-sqlmap
spec:
  order: 10
  metadata:
    id: 100001
    phase: 1
  chain:
    - targets:
        - name: REQUEST_HEADERS
          selector: User-Agent
      operator:
        name: rx
        value: (?i)sqlmap
      actions:
        disruptive:
          type: deny
        data:
          - type: status
            value: "403"
---
apiVersion: waf.kubewaf.io/v1alpha1
kind: WAFPolicy
metadata:
  name: sqlmap
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: Gateway
      name: eg
  customRules:
    - kind: SecRule
      name: block-sqlmap
  mode: Blocking
  inspection: RequestOnly
```

`Include` is the same shape for files. OWASP CRS is two objects, not a chart:

- `@crs-setup.conf`, placement `BeforeCRS`, order 20
- `@owasp_crs/*.conf`, placement `AfterCRS`, order 10

`config/samples/waf/crs.yaml` is that ruleset as a WAFPolicy on the quickstart HTTPRoute: paranoia 1, Blocking, RequestOnly. Paranoia and the other setup fields are a `CRS` object named by a RuleSet. Removals and retargets are an `Exclusion`. `config/samples/seclang/crs.yaml` is a WAFPolicy on the same route with the embedded CRS. `hack/local-e2e.sh --crs` applies `config/samples/seclang/crs.yaml`. Apply only one of them to a given route.

`RuleSet` is an ordered list of references. `WAFPolicy.spec.customRules` selects `SecRule`, `SecAction`, `Include`, and `Exclusion` in the policy namespace. `ruleSetRefs` name a `RuleSet` only. `SecRule` and `SecAction` refs use group `seclang.kubewaf.io`. `Include`, `RuleSet`, `CRS`, and `Exclusion` refs use group `waf.kubewaf.io`. Cross-namespace names need a `gateway.networking.k8s.io/v1` ReferenceGrant in the target namespace; the chart does not install that CRD. `config/samples/seclang/scanners.yaml` is three scanner SecRules, a RuleSet, the grant, and a WAFPolicy in another namespace. Decisions are in `docs/rulesets.md`. CRS setup fields are in `docs/crs.md`. Exclusions are in `docs/exclusions.md`. Shared rules and the 0-100 score are in `docs/shared-rules.md`. Kyverno can call `POST /v1/score` at admission; that endpoint and the sample policies are in `docs/score.md`.

## How a change reaches Envoy

The operator watches `SecRule`, `SecAction`, `Include`, `RuleSet`, `CRS`, `Exclusion`, `WAFPolicy`, and, when the cluster serves it, `ReferenceGrant`. A spec change is compiled into SecLang and written as the `directives` list on one `EnvoyExtensionPolicy` named `kubewaf-p-<name>`. Envoy Gateway sends that policy to Envoy over xDS. The operator does not push xDS itself. `@pmFromFile` bodies are the exception: they are keys in ConfigMap `kubewaf-seclang` in the proxy namespace, and Envoy re-reads them when the filter config's `SecMarker` hash changes.

A ConfigMap include is mounted under `/etc/kubewaf/seclang`. `@coraza.conf` stays in the filter preamble.

An HTTPRoute `WAFPolicy` replaces the Gateway policy for that route. It does not stack a second filter.

## Reload

The `SecMarker` in the filter config is the hash of the bundle. Envoy re-reads Include files only when that marker changes. If the first load is rejected because kubelet has not projected the ConfigMap yet, the operator appends `rN` to the marker and publishes again. Envoy Gateway keeps the previous listener and does not put that rejection on the Gateway status, so the operator reads it from the envoy container log (and from a Gateway or `EnvoyExtensionPolicy` condition when one is present).

## Development

```bash
make test
make build
bash test/e2e/v1alpha1/run.sh
```

The CI Kind script needs Docker, kind, kubectl, and Helm. It installs Envoy Gateway v1.10.0 and expects a clean GET to return 200 and `User-Agent: sqlmap/1.0` to return 403.

`hack/local-e2e.sh` is the same stack for a machine you can reuse. Run it from anywhere inside the checkout (`make local-e2e` does the same). It keeps the Kind cluster unless you pass `--no-keep`. `--fresh` deletes that cluster first, `--wafpolicy` adds the WAFPolicy 200/403 case, `--crs` applies `config/samples/seclang/crs.yaml` to the quickstart route and expects a clean GET 200 and SQLi, XSS, path traversal, and a scanner User-Agent to return 403, `--port-forward` reaches the Gateway through kubectl, and `--cleanup` deletes the cluster and exits. The runtime is Docker when `docker info` succeeds, otherwise Podman (`KIND_EXPERIMENTAL_PROVIDER=podman`). Override with `--runtime docker|podman` or `CONTAINER_RUNTIME`. Rootless Podman uses port-forward, same as rootless Docker. On NixOS, `nix-shell -p podman` supplies a missing runtime. Kind on rootless Podman needs cgroup v2 delegated to the user; if create fails, rerun under `systemd-run --scope --user`.

```bash
hack/local-e2e.sh
hack/local-e2e.sh --fresh --wafpolicy
hack/local-e2e.sh --crs
hack/local-e2e.sh --runtime podman
CONTAINER_RUNTIME=podman make local-e2e ARGS='--crs'
```
