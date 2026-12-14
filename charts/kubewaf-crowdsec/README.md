# kubewaf-crowdsec

CrowdSec hub AppSec rules as `CrowdSecCollection` objects, plus `SecRule` objects for hub files that `csc-convert` resolved. Hub commit `f94a27a76ee230cadce04a294a6f048fa0910b54`. `crowdsecurity/crs` and `crowdsecurity/crs-4.31` are not included: kubeWAF already ships that baseline as `CRS`. `skip.txt` leaves out rules that do not admit.

The kubeWAF CRDs must already exist. Point a `RuleSet` at the collections you want, and a `WAFPolicy` at that `RuleSet`. A policy expands at most 128 objects.

```bash
helm install kubewaf-crowdsec ./charts/kubewaf-crowdsec -n default
```

## Values

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| allowedNamespaces | object | `{"from":"Same"}` | Who may reference these objects. from is Same, All, or Selector. |
| exclude | list | `[]` | Extra DNS names to leave out. |
| include | list | `[]` | DNS names to install. Empty installs every file except skip.txt and exclude. |
| labels | object | `{}` | Labels merged onto every object. |
| namespace | string | `""` | metadata.namespace. Empty uses the release namespace. |
