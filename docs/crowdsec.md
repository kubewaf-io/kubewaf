# CrowdSecCollection

`CrowdSecCollection` is namespaced and lives in `waf.kubewaf.io/v1alpha1` (short name `csc`). A `RuleSet` names it the same way it names an `Include` or an `Exclusion`. A `WAFPolicy` can also select one in its own namespace with `customRules`. Another namespace may reference it when `spec.allowedNamespaces` permits that namespace. `from` is `Same` (the default), `All`, or `Selector`. The object's own namespace is always allowed. A missing object is `NotFound`. An object that exists and does not permit the namespace is `RefNotPermitted`. An object that is not Ready is `NotReady`. Those reasons are written on the WAFPolicy `RulesResolved` condition.

The spec follows CrowdSec v1.8.3 (`8a7a177463d6e2a4505eed6e83a624c68319edd7`). Collection keys match `collections/*.yaml` and [collection_schema.yaml](https://github.com/crowdsecurity/crowdsec-yaml-schemas/blob/main/collection_schema.yaml): `name`, `description`, `author`, `tags`, `parsers`, `scenarios`, `postoverflows`, `collections`, `contexts`, `appsec-configs`, `appsec-rules`, and `labels`. Each `appsec-rules` item is an `appsec-rules/*.yaml` document, not the hub name string a collection file lists. The operator inlines the document so it can translate it. `parsers`, `scenarios`, `postoverflows`, `collections`, `contexts`, and `appsec-configs` are stored and are not installed as CrowdSec hub items.

An AppSec document matches `pkg/appsec/appsec_rules_collection.go` `AppsecCollectionConfig` and [appsec_rules_schema.yaml](https://github.com/crowdsecurity/crowdsec-yaml-schemas/blob/main/appsec_rules_schema.yaml): `name`, `description`, `format`, `severity`, `rules`, `seclang_rules`, `seclang_files_rules`, `labels`, and `data`. Each `rules` item matches `pkg/appsec/appsec_rule.CustomRule`: `zones`, `variables`, `transform`, `match.type`, `match.value`, `match.not`, `and`, `or`, `body_type`, `name`, and `severity`. `data` matches `pkg/enrichment.DataProvider` (`source_url`, `dest_file`, `type`, `cache`, `strategy`, `size`, `ttl`). `source_url` is not downloaded. `seclang_files_rules` names files in the CrowdSec data directory. This operator does not load that directory, so a non-empty list fails translation and the object stays not Ready.

`rules[]` is translated with `github.com/crowdsecurity/crowdsec/pkg/appsec/appsec_rule` `Convert` (`ModsecurityRule` / `modsecurity`). That package is public, imports only the standard library and `github.com/corazawaf/coraza/v3/types`, and stays on Coraza v3.8.1. `seclang_rules` are copied through as SecLang. The parent `severity` replaces each top-level item's severity before translation, matching CrowdSec `loadCustomRules`. Generated ids in `980091`-`980119` (including `980100`) and `989000`-`998999` are rejected.

`spec.order` and `spec.placement` are kubeWAF fields. `AfterCRS` (the default) writes the SecLang with the other custom rules. A collection reached through a RuleSet is written after the pseudo-header exclusion, with the other RuleSet lines. `status.secLang` is the translated text. `status.ruleIDs` lists the ids. `Ready` is True when translation and Coraza parse succeed. The operator exports `kubewaf_crowdseccollection_ready`.

```yaml
apiVersion: waf.kubewaf.io/v1alpha1
kind: CrowdSecCollection
metadata:
  name: vpatch-cve-2017-9841
spec:
  name: crowdsecurity/vpatch-CVE-2017-9841
  description: PHPUnit RCE
  author: crowdsecurity
  tags: [waf]
  appsec-rules:
    - name: crowdsecurity/vpatch-CVE-2017-9841
      description: "PHPUnit RCE (CVE-2017-9841)"
      rules:
        - and:
            - zones: [URI]
              transform: [lowercase]
              match:
                type: endsWith
                value: /util/php/eval-stdin.php
      labels:
        type: exploit
        service: http
        confidence: 3
        spoofable: 0
        behavior: "http:exploit"
        label: "PHPUnit - RCE"
        classification: [cve.CVE-2017-9841]
  allowedNamespaces:
    from: Same
```

A RuleSet names it with group `waf.kubewaf.io` and kind `CrowdSecCollection`.
