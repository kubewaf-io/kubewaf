# Changelog

All notable changes to kubeWAF are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0-beta.6] - unreleased

### Added

`Exclusion.spec.match.methods` accepts the WebDAV methods CardDAV and CalDAV use: `PROPFIND`, `PROPPATCH`, `MKCOL`, `COPY`, `MOVE`, `LOCK`, `UNLOCK`, `REPORT`, and `MKCALENDAR`. It also accepts `ACL`, `SEARCH`, and `QUERY`. `WAFPolicy.spec.requestBodyAccessExceptions` uses the same list.

### Changed

RuleSet expansion stops at 1024 objects instead of 128. The count includes RuleSets and `customRules`. A policy can include every CrowdSecCollection the kubewaf-crowdsec chart installs.

## [0.3.0-beta.5] - unreleased

### Security

The operator links Coraza v3.9.0. That release fixes 18 advisories in body processors, operators, transformations, variables, rule flow control, and the audit log, including XML request-body memory exhaustion. `REQUEST_URI` is percent-decoded once, and `@rx` anchors `^` and `$` to the whole value. The Envoy composer image is still the platform's. Composer 0.18.0 embeds Coraza v3.9.0.

### Added

`WAFPolicy.spec.logging.audit` can emit Coraza audit records through composer 0.18 `SecAuditLogType envoy`. `spec.metrics.ruleMatches` and `spec.metrics.matchedRulesMetadata` turn on `waf_rule_matched` and `io.builtonenvoy.waf` matched-rule metadata. Both stay off by default so composer 0.13 and 0.16 keep the previous filter JSON. Raw `SecAudit*` directives in tenant SecLang are rejected.

### Changed

The sample EnvoyProxy, `hack/local-e2e.sh`, and `test/e2e/v1alpha1/run.sh` pin composer `0.18.0`.

`config/prometheus/kubewaf-waf-rules.yaml` uses composer `waf_tx_*` and `waf_rule_matched` instead of `modsecurity_proxy_wasm_*` names. Operator alerts use the metrics the operator exports.

`helm-values-schema-json` is pinned to v3.0.1. `charts/kubewaf/values.schema.json` is the schema that plugin writes.

README CrowdSec links point at [the CrowdSec documentation](https://kubewaf.io/docs/configure/crowdsec). `docs/crowdsec.md` is a contributor page.

## [0.3.0-beta.4] - unreleased

### Security

The operator links Coraza v3.8.2. That release fixes JSON and multipart request-body CPU exhaustion and a large set of parser, variable, and operator gaps in v3.8.1. The Envoy composer image is still the platform's, and Composer 0.13.0 embeds Coraza v3.8.1, so the data plane does not pick up those fixes until that image is rebuilt.

### Added

`WAFPolicy.spec.requestBodyAccessExceptions` turns request body access off for matching paths and methods. Each entry emits a phase-1 `ctl:requestBodyAccess=off` rule so a large upload can stay on one Full-inspection policy. User `SecRule` objects still cannot turn body access off.

csc-convert sets a presence label `crowdsec.kubewaf.io/<prefix>-<id>: "true"` for each CVE, CWE, and ATT&CK classification value, including when a prefix has several values.

### Changed

Block-summary SecLang escapes `"` as `\"` so Coraza v3.8.2 accepts the action argument. v3.8.2 unescapes it before logging, so the error callback still receives JSON. Composer 0.13.0 stores the backslashes; `blocklog.Parse` and `blocklog.Join` accept both. On v3.8.2, `%{rule.severity}` in `matches` is the severity number (`2` for critical) instead of the name.

## [0.3.0-beta.3] - unreleased

### Added

csc-convert copies appsec-rule labels onto CrowdSecCollection metadata.

## [0.3.0-beta.2] - unreleased

### Fixed

Admission no longer rejects references to objects not yet created, fixes GitOps/Flux applies.

## [0.3.0-beta.1] - unreleased

### Added

`CrowdSecCollection` (`waf.kubewaf.io/v1alpha1`) holds CrowdSec hub AppSec YAML. `rules[]` and inline `seclang_rules` are compiled to SecLang with CrowdSec v1.8.3 `pkg/appsec/appsec_rule`. The operator does not fetch files. A RuleSet or a same-namespace `customRules` entry can name it. Cross-namespace use is `spec.allowedNamespaces` (`Same`, `All`, or `Selector`).

`cmd/csc-convert` writes those manifests from hub YAML. `type: modsec` files and `seclang_files_rules` become `SecRule` objects, and a RuleSet references them. The packaged rules are in [kubewaf-io/crowdsec-rules](https://github.com/kubewaf-io/crowdsec-rules).

### Changed

The sample composer image tag is `0.17.0`. The operator module dependency on Envoy Gateway is v1.10.1. Docs call the 0-100 score a quality score. `status.score`, `POST /v1/score`, and `kubewaf_wafpolicy_score` are unchanged.

## [0.2.0-beta.2] - unreleased

### Breaking

ReferenceGrant is no longer honored. Cross-namespace use of a RuleSet, CRS, Include, or Exclusion is `spec.allowedNamespaces` (`Same`, `All`, or `Selector`). `SecRule` and `SecAction` names stay in the referrer's namespace.

A ReferenceGrant that allowed namespaces `team-a` and `team-b` becomes:

```yaml
spec:
  allowedNamespaces:
    from: Selector
    selector:
      matchExpressions:
        - key: kubernetes.io/metadata.name
          operator: In
          values: [team-a, team-b]
```

`kubernetes.io/metadata.name` is set by the API server and cannot be spoofed. In a multi-tenant cluster, select on a label tenants cannot set.

## [0.2.0-beta.1] - unreleased

### Breaking

This release replaces the v1beta1 operator. There is no conversion webhook. Uninstall 0.1.x, delete the old CRDs and objects, apply the chart CRDs, and create the objects again.

`SecRule` and `SecAction` stay `seclang.kubewaf.io/v1alpha1`. `Include`, `RuleSet`, `CRS`, `Exclusion`, and `WAFPolicy` are `waf.kubewaf.io/v1alpha1`. `SecLangPolicy` is removed. `WAFPolicy` is the only attachment. The chart installs `cmd/operator`. Envoy Gateway loads Coraza from a platform-owned `EnvoyProxy`. That composer image must be built with `coraza.disabled_operators.inspectFile`. Coraza v3.8.1 has no build tag for `setenv`; the API reject is the control for it. kubeWAF writes `kubewaf-seclang` when a bundle has data files, and one `EnvoyExtensionPolicy` per WAFPolicy (`kubewaf-p-<name>`). v1beta1, Wasm, ECDS, the extension server, `ClusterWAFPolicy`, `ClusterRuleSet`, and the Istio and Cilium integrations are removed. Upgrading this chart's CRDs is `helm show crds oci://ghcr.io/kubewaf-io/charts/kubewaf --version <chart> | kubectl apply --server-side --force-conflicts -f -`.

## [0.1.0-beta.1] - 2026-07-30

First public **beta candidate** packaging cut. APIs remain `v1beta1` and may change.

### Added

- **Validating admission webhooks** for SecRule, SecAction, RuleSet, WAF (`internal/webhook`, Helm `webhooks.enabled`)
- **CI gate (PR)**: EG smoke (`test-e2e.yml`) + **full matrix** (`test-e2e-release.yml`: EG path-b provider smoke + Path B FTW, Istio, Cilium)
- **Wasm dual catalog**: path-b (default, CI) and full (`*-full`, Path A second-class) published from the engine release
- **CI gate (main)**: EG smoke only (full matrix not on main pushes)
- **CI gate (release tags)**: full matrix before GoReleaser; local `make test-e2e-release`
- website2 docs: Beta status page, engine matrix, security/CoC/contributing, webhooks (website2-canonical; root stubs)
- `WAF.spec.mode`: `Blocking` (default) or `DetectionOnly` (`SecRuleEngine DetectionOnly`) for safe rollouts
- WAF status: `mode`, `rulesLoaded`, `actionsLoaded`, `directivesCount`, `renderedDirectives` (size-capped)
- kubectl printer columns on `WAF` and `RuleSet`
- Kubernetes events on WAF Ready / NotReady transitions
- Accurate `kubewaf_rules_loaded` metric (SecRule count, not raw object list length)
- RuleSet `status.rulesLoaded` / `actionsLoaded` and back-reference cleanup on delete
- Enforced `RuleSet.spec.allowedRules` on the owner when resolving cross-namespace rules

### Changed

- Default `WAF.spec.logLevel` **1** (error) instead of **7** (max debug)
- Operator logger defaults to production (not development); pprof only with `--enable-pprof`
- Helm chart / app version `0.1.0-beta.1` (was `0.0.0`)
- Kustomize project name / labels: `wafv2` → `kubewaf`

### Fixed

- Scaffold RuleSet reconciler did not persist its finalizer
- `allowedRules` was effectively a no-op (type assert never matched unstructured targets)
- `CleanupBackReferences` was a stub (orphaned SecRule/SecAction finalizers)

### Security

- Removed unconditional pprof listener on `:6060`

[0.1.0-beta.1]: https://github.com/kubewaf-io/kubewaf/releases/tag/v0.1.0-beta.1
