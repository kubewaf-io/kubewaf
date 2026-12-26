# kubeWAF

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Go](https://img.shields.io/badge/Go-1.27-blue)](https://go.dev/)

kubeWAF is a web application firewall for the Kubernetes Gateway API. A `WAFPolicy` attaches to a Gateway or HTTPRoute through `targetRefs`. The operator compiles it into an Envoy Gateway `EnvoyExtensionPolicy`, and Coraza with the OWASP Core Rule Set evaluates each request.

Docs: [https://kubewaf.io/docs/overview](https://kubewaf.io/docs/overview).

## Features

`waf.kubewaf.io/v1alpha1`:

- **WAFPolicy** (`wafp`). `mode` is `Blocking` (default) or `DetectionOnly`. `inspection` is `RequestOnly` (default) or `Full`. Request body access defaults to on, and response body access defaults to off. `requestBodyAccessExceptions` turns body access off for matching paths and methods, so a large upload does not have to leave the policy. Every policy includes the embedded OWASP CRS. `ruleSetRefs` name `RuleSet` objects. `customRules` select `SecRule`, `SecAction`, `Include`, `Exclusion`, and `CrowdSecCollection` objects in the policy namespace. An HTTPRoute policy replaces a Gateway policy for that route. `status.score` is a 0–100 value and a grade (`A`, `B`, `C`, `D`, or `F`). `status.findings` explains the score. An optional `rateLimit` writes a local Envoy Gateway `BackendTrafficPolicy`.
- **RuleSet** (`rs`) is an ordered list of references.
- **CRS** (`crsc`) sets paranoia and the other CRS setup values. A RuleSet names it. With no CRS object, paranoia is 1.
- **Exclusion** (`excl`) removes or retargets CRS rules.
- **Include** (`inc`) adds a SecLang file.
- **CrowdSecCollection** (`csc`) is CrowdSec hub AppSec YAML compiled to SecLang. A RuleSet names it. `csc-convert` copies appsec-rule labels to `crowdsec.kubewaf.io/` metadata. The packaged rules are [kubewaf-io/crowdsec-rules](https://github.com/kubewaf-io/crowdsec-rules). See the [CrowdSec documentation](https://kubewaf.io/docs/configure/crowdsec).

`SecRule` (`sr`) and `SecAction` (`sa`) are `seclang.kubewaf.io/v1alpha1`.

A name in another namespace is allowed when that object's `spec.allowedNamespaces` permits the referrer's namespace. `from` is `Same` (the default), `All`, or `Selector`.

`POST /v1/score` stays off until `score.enabled` is set. Kyverno can call it to require a minimum score. The operator exports metrics, and the proxy logs block decisions.

## Quickstart

Point a Gateway at an EnvoyProxy that loads Coraza. Steps are in [Envoy Gateway](https://kubewaf.io/docs/install/envoy-gateway). The operator image is `ghcr.io/kubewaf-io/kubewaf`. The chart installs into the Helm release namespace. This example uses `kubewaf-system`. `proxyNamespace` defaults to `envoy-gateway-system`.

```bash
helm install kubewaf oci://ghcr.io/kubewaf-io/charts/kubewaf --version 0.3.0-beta.4 -n kubewaf-system --create-namespace
```

A policy in the same namespace as Gateway `eg`:

```yaml
apiVersion: waf.kubewaf.io/v1alpha1
kind: WAFPolicy
metadata:
  name: edge
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: Gateway
      name: eg
  mode: Blocking
```

## Documentation

- [Overview](https://kubewaf.io/docs/overview)
- [Getting started](https://kubewaf.io/docs/overview/getting-started)
- Install: [Envoy Gateway](https://kubewaf.io/docs/install/envoy-gateway), [Helm](https://kubewaf.io/docs/install/helm), [Upgrades](https://kubewaf.io/docs/install/upgrades)
- Configure: [WAFPolicy](https://kubewaf.io/docs/configure/wafpolicy), [RuleSets](https://kubewaf.io/docs/configure/rulesets), [CRS](https://kubewaf.io/docs/configure/crs), [Exclusions](https://kubewaf.io/docs/configure/exclusions), [CrowdSec collections](https://kubewaf.io/docs/configure/crowdsec), [Custom rules](https://kubewaf.io/docs/configure/custom-rules)
- Operate: [Score](https://kubewaf.io/docs/operate/score), [Minimum score](https://kubewaf.io/docs/operate/minimum-score), [Observability](https://kubewaf.io/docs/operate/observability)
- Reference: [CRDs](https://kubewaf.io/docs/reference), [Score API](https://kubewaf.io/docs/reference/score-api)

## Development

`make test` and `make build`. The Kind smoke script is `bash test/e2e/v1alpha1/run.sh`. Details are in [CONTRIBUTING.md](CONTRIBUTING.md).
