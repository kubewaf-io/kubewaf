# CrowdSec internals

This page is for working on `CrowdSecCollection` support. To use it, see the [CrowdSec documentation](https://kubewaf.io/docs/configure/crowdsec).

## Code

| Path | Contents |
| --- | --- |
| `api/waf/v1alpha1/crowdsec_types.go` | The API type |
| `internal/crowdsec` | Translation to SecLang, reserved IDs, the Ready metric |
| `internal/webhook/v1alpha1.go` | Admission (`admitCrowdSec`) |
| `internal/controller/v1alpha1/crowdsec.go` | Status and the `Ready` condition |
| `internal/resolve/resolve.go` | Expansion into a `WAFPolicy` |
| `cmd/csc-convert`, `internal/cscconvert` | Converts hub files to manifests |
| `internal/crowdsec/hubload` | Checks translation against vendored hub rules |

## How a rule reaches a policy

`crowdsec.Translate` turns `appsec-rules` into SecLang. `rules[]` go through `Convert` from CrowdSec's `pkg/appsec/appsec_rule`, and `seclang_rules` are copied through. No other part of the spec produces SecLang.

Translation runs in three places:

1. **Admission** translates, parses and checks the result, and rejects the object on failure.
2. **The controller** does the same and writes `status.secLang`, `status.ruleIDs` and `Ready`.
3. **Resolution** requires `Ready`, then translates again from the spec. It does not read `status.secLang`. It also rejects an ID that two collections share.

## Constraints

- The operator does not fetch files. Anything that needs hub data belongs in `csc-convert`, which inlines it.
- The API field names follow CrowdSec's YAML. `parsers`, `scenarios`, `postoverflows`, `collections`, `contexts` and `appsec-configs` are stored and have no effect.
- kubeWAF writes its own rules with the IDs `980091`-`980119`, `988000`-`988015` and `989000`-`998999`. Translation rejects them. A new internal range has to be added to `reserved` in `internal/crowdsec/translate.go`.

## Making changes

`make test` runs the unit tests. `test/e2e/v1alpha1/run.sh` applies `test/e2e/v1alpha1/crowdsec.yaml` on a Kind cluster.

`TestTranslateVendoredHubRules` compares the vendored rules that cannot be probed with `expectedHubSkips`. It fails when a rule starts or stops being skipped, so update that map when the change is intended. The vendored rules are a sample of the hub, at the commit in `internal/crowdsec/hubload/testdata/hub/SOURCE`.

After changing the API type, run `make generate manifests`. The website keeps its own copy of the CRD schemas, so its reference pages need regenerating too.

The CrowdSec version is pinned in `go.mod`. When upgrading it, check the API type against CrowdSec's rule format.

The [crowdsec-rules](https://github.com/kubewaf-io/crowdsec-rules) chart is generated with a pinned release of `csc-convert`. Converter changes reach the chart only after a kubeWAF release and a pin update there.
