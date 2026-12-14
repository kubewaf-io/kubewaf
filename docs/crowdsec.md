# CrowdSecCollection

`CrowdSecCollection` (`waf.kubewaf.io/v1alpha1`, short name `csc`) holds CrowdSec hub YAML and compiles its AppSec rules to SecLang. A `RuleSet` names it like an `Include`. `allowedNamespaces` is `Same` (default), `All`, or `Selector`.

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

```yaml
apiVersion: waf.kubewaf.io/v1alpha1
kind: RuleSet
metadata:
  name: edge
spec:
  ruleRefs:
    - group: waf.kubewaf.io
      kind: CrowdSecCollection
      name: vpatch-example
```

`rules[]` is translated with CrowdSec v1.8.3 `pkg/appsec/appsec_rule` `Convert`. That package imports only the standard library and Coraza v3 types, so this module uses it directly. `seclang_rules` are copied through.

Limits:

- `seclang_files_rules` points at files in the CrowdSec data directory. This operator does not load them, so the collection is not Ready.
- Nested `and` / `or` use the same fields. Kubernetes cannot put that type inside itself, so those two fields are stored without a nested schema.
- Generated ids in `980091`-`980119` (including `980100`) and `989000`-`998999` are rejected.
- `parsers`, `scenarios`, `postoverflows`, `collections`, `contexts`, and `appsec-configs` are stored and are not installed as hub items.
- `source_url` on `data` is not downloaded.

`cmd/csc-convert` writes these objects from hub `appsec-rules/*.yaml` and `collections/*.yaml`. The `kubewaf-crowdsec` chart is that output for hub commit `f94a27a76ee230cadce04a294a6f048fa0910b54`.
