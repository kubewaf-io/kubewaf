# CrowdSecCollection

`CrowdSecCollection` (`waf.kubewaf.io/v1alpha1`, short name `csc`) holds CrowdSec hub YAML and compiles `rules[]` and inline `seclang_rules` to SecLang. The operator does not fetch files. A `RuleSet` names the object. `allowedNamespaces` is `Same` (default), `All`, or `Selector`.

```yaml
apiVersion: waf.kubewaf.io/v1alpha1
kind: CrowdSecCollection
metadata:
  name: vpatch-example
spec:
  name: crowdsecurity/vpatch-example
  appsec-rules:
    - name: crowdsecurity/vpatch-example
      description: example
      rules:
        - zones: [URI]
          transform: [lowercase]
          match:
            type: endsWith
            value: /admin
```

`rules[]` is translated with CrowdSec v1.8.3 `pkg/appsec/appsec_rule` `Convert`. `seclang_rules` are copied through. Generated ids in `980091`-`980119` and `989000`-`998999` are rejected. `parsers`, `scenarios`, `postoverflows`, `collections`, `contexts`, and `appsec-configs` are stored and are not installed.

`cmd/csc-convert` reads hub YAML. `--data-dir` is a local hub-data checkout. Without it, the tool fetches `source_url` over HTTPS. `type: modsec` files and `seclang_files_rules` become `SecRule` objects named `<collection>-<id>`, and a `RuleSet` references them. `@pmFromFile` and `@ipMatchFromFile` are inlined as `@pm`, `@rx`, or `@ipMatch` when the body fits. A file or a directive that does not fit is omitted and printed. A disallowed directive or a reserved id is not written out.

`crowdsecurity/crs` and `crowdsecurity/crs-4.31` are left out of the `kubewaf-crowdsec` chart. kubeWAF already ships that baseline as `CRS`. Pass `--include-crs` to convert them anyway.
