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

`cmd/csc-convert` reads hub YAML. `--data-dir` is a local hub-data checkout. Without it, the tool fetches `source_url` over HTTPS. `type: modsec` files and `seclang_files_rules` become `SecRule` objects named `<collection>-<id>`, and a `RuleSet` references them. `@pmFromFile` and `@ipMatchFromFile` are inlined as `@pm`, `@rx`, or `@ipMatch` when the body fits. A directive that does not fit is omitted and printed. `--include-crs` also converts `crowdsecurity/crs` and `crowdsecurity/crs-4.31`. Those duplicate the CRS baseline kubeWAF already ships.

AppSec rule `labels` are copied onto the CrowdSecCollection. `behavior`, `confidence`, `service`, `spoofable`, and `type` become metadata labels under `crowdsec.kubewaf.io/`. Classification entries `cve.X`, `cwe.X`, and `attack.X` become `crowdsec.kubewaf.io/cve`, `crowdsec.kubewaf.io/cwe`, and `crowdsec.kubewaf.io/attack`. Other prefixes are skipped. A value is rewritten to a Kubernetes label value of at most 63 characters (`http:exploit` becomes `http_exploit`); a value that cannot be made valid is dropped. The free-text `label` is the annotation `crowdsec.kubewaf.io/label`. A key is set only when every appsec rule in the collection has that same value. Conflicting keys are omitted. A classification prefix with more than one value is not a label. When the classification list does not fit in labels, it is the annotation `crowdsec.kubewaf.io/classification`, sorted and comma-joined. A repeated `--label` flag replaces the derived label with the same key.

The packaged hub chart is [kubewaf-io/crowdsec-rules](https://github.com/kubewaf-io/crowdsec-rules).
