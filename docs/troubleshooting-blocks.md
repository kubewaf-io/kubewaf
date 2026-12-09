# Reading a block

kubeWAF writes phase-5 SecLang, rule id `980100`, that logs one JSON object when the inbound anomaly score reaches `TX:inbound_anomaly_score_threshold`. Composer prints that message from Coraza's error callback. Schema `v2` keeps every v1 field. A line with no `schema` is v1.

| Field | Meaning |
|---|---|
| `schema` | `v2`. Absent on older lines |
| `event` | `kubewaf.block` or `kubewaf.detect` |
| `action` | `deny` or `detect` |
| `policy` | `namespace/name` of the WAFPolicy or SecLangPolicy |
| `policy_kind` | `WAFPolicy` or `SecLangPolicy` |
| `route` | `namespace/Kind/name` of each target, comma-separated |
| `host` | `Host` header (`:authority`) |
| `method` | HTTP method |
| `path` | URL path |
| `client_ip` | TCP peer Coraza saw (`REMOTE_ADDR`) |
| `score` | `TX:blocking_inbound_anomaly_score`, the total CRS 4 compares with the threshold. A policy that sets only `TX:inbound_anomaly_score` still fills this field |
| `threshold` | inbound anomaly threshold |
| `paranoia` | blocking paranoia level |
| `request_id` | `x-request-id`, the same value Envoy puts in the access log |
| `scores.pl1` … `pl4` | `TX:inbound_anomaly_score_pl1` through `pl4` |
| `families` | CRS category counters: `sqli`, `xss`, `rfi`, `lfi`, `rce`, `php`, `protocol`, `session`. Some protocol rules increment only the paranoia counter, so `protocol` can stay `0` |
| `matches` | url-encoded list of `id/severity:target` records, separated by `~`. A leading `.` is a sentinel |
| `matches_truncated` | `1` when the list was longer than 4000 characters |

`target` is the Coraza variable, for example `REQUEST_COOKIES:Session-A` or `REQUEST_HEADERS::path`. That is the string an Exclusion uses. Header keys are stored lowercase (`REQUEST_HEADERS:range`). `internal/blocklog.Parse` decodes `matches` into `rules` (`id`, `severity`, `variable`). It drops `TX:` targets, which are CRS control flow, and duplicate records.

SecLang cannot walk `MatchedRules()`. The list is built by appending `setvar` onto CRS detection ids `911100-944999` and `950100-956999` (each thousand starts at `x100`, so the paranoia-gate rules `xx011`-`xx018` are skipped). Two limits follow from that:

- A chain starter records a hit when its own variables match, even if a later link fails. Coraza runs `setvar` before the chain completes. `TX:` hits from that are dropped by the parser; a starter that matched a request variable can still appear.
- Rule messages are not on the line. CRS messages contain apostrophes, and SecLang has no JSON escape. Map the id to the CRS message offline. Per-rule paranoia tags are not on the line either. Use `scores.plN` and the CRS id.

`matches` does not include the matched bytes unless `spec.logging.matchedValues` is true. The value is then `id/severity:target=value`. The whole list is url-encoded, so a quote in the value does not break the JSON. A `~` inside a value can split the record. The field is off by default.

`internal/blocklog.FromTransaction` still builds `rules` from the transaction, including `msg` and the `paranoia-level/N` tag. Composer 0.13.0 does not call it. The SecLang line is what gets logged. See [upstream-composer-block-logs.md](upstream-composer-block-logs.md).

## Logging knob

`spec.logging.level` on WAFPolicy and SecLangPolicy:

- `Normal` (default) emits `SecDebugLogLevel 0`. Coraza then drops the `key not found in collection` warnings CRS prints when a macro such as `%{tx.942130_matched_var_name}` misses.
- `Debug` emits `SecDebugLogLevel 4`, and those warnings come back.

This does not change Composer's slog/zap wrapper. Stack traces on rule warnings, and warning rules logged at error, are Composer bugs. They are described in the upstream note.

## Session-A false positive

Envoy Gateway's session-persistence cookie `Session-A` is base64 of a small protobuf (the upstream address). At paranoia 2 and above, CRS rule **942340** (SQLi comment / auth-bypass probe) matches `REQUEST_COOKIES:Session-A`. The match adds 5 to the inbound anomaly score. With the default threshold of 5, rule **949110** denies the request. A GET with no body is still labeled `waf_request_body_blocked` by Composer 0.13.0, because phase 2 runs at the end of the headers and the module always uses that reason string for a phase-2 deny.

Exclude the cookie from that rule with an Exclusion. A WAFPolicy names it from `customRules`, or a RuleSet does:

```yaml
apiVersion: seclang.kubewaf.io/v1alpha1
kind: Exclusion
metadata:
  name: session-a
  namespace: buttah-cloud-prod
spec:
  reason: Envoy Gateway Session-A cookie matches CRS 942340
  rules:
    ids: [942340]
  targets:
    - REQUEST_COOKIES:Session-A
```

A `RuleSet` names that object, or a WAFPolicy in the same namespace selects it with `customRules`. The compiler emits, after the CRS include:

```
SecRuleUpdateTargetById 942340 "!REQUEST_COOKIES:Session-A"
```

The same line can be placed in `spec.postDirectives` on a SecLangPolicy. A WAFPolicy does not have that field. `SecRuleUpdateTargetById` must appear before `SecRuleRemoveById` for that id. To drop every rule tagged for the SQLi family instead, use an Exclusion with `rules.tags: ["attack-sqli"]` and no targets, which emits `SecRuleRemoveByTag attack-sqli`. Prefer the single target update: it keeps 942340 for query arguments and form fields.

`SecRuleUpdateTargetByTag` is the same idea for a whole tag, on a SecLangPolicy:

```yaml
postDirectives:
  - 'SecRuleUpdateTargetByTag "attack-sqli" "!REQUEST_COOKIES:Session-A"'
```

Use that only when many SQLi rules match the cookie. It also removes the cookie from rules you may still want.

The admission webhook syntax-checks `SecRuleUpdateTargetById` and `SecRuleUpdateTargetByTag` without loading CRS, so a CRS id in `postDirectives` is accepted. An update that follows `SecRuleRemoveById` for the same id is still rejected. A rejected line is quoted in the error; it is not `Invalid value: ""`.

## HTTP/2 pseudo-headers

Composer 0.13.0 copies every Envoy header into Coraza, including the HTTP/2 pseudo-headers `:path`, `:authority`, `:method`, and `:scheme`. Those are not request headers. ModSecurity, nginx, and coraza-proxy-wasm do not expose them as `REQUEST_HEADERS`. kubeWAF does not add them; the loop is `OnRequestHeaders` in `extensions/composer/waf/waf.go` (`headers.GetAll()` then `AddRequestHeader`). Phase 2 then runs from that same function when the headers end the stream (`handleRequestBody` at `waf.go` 251 and 655), so a bodyless GET is still scored in phase 2. The response loop copies `:status` the same way.

CRS 4.25 rule **941120** (paranoia 1, XSS event handler) inspects the whole `REQUEST_HEADERS` collection. A thumbnail URL whose cache key starts with `on` matches `=on...=&` in `:path`:

```text
/api/assets/<id>/thumbnail?size=thumbnail&c=onUJHghWlwdoiIiHeIWHeGiIJZBvBLg=&edited=true
```

The logged variable is `REQUEST_HEADERS::path`. Excluding `ARGS:c` does not cover that copy of the raw URL. The argument value itself does not match 941120: the `=` before `on` is the query separator, not part of `ARGS:c`. At paranoia 4, rule **920274** matches `?`, `&`, and `=` in the same header and blocks Immich's websocket (`/api/socket.io/?EIO=4&transport=websocket`, `/api/memories?order=desc&page=1&size=250`).

kubeWAF appends this after `Include @owasp_crs/*.conf`, before a SecLangPolicy's `postDirectives`:

```text
SecRuleUpdateTargetByTag OWASP_CRS "!REQUEST_HEADERS::path|!REQUEST_HEADERS::authority|!REQUEST_HEADERS::method|!REQUEST_HEADERS::scheme"
```

That is the skip until Composer stops copying `:`-prefixed names. Ordinary headers stay in the rules. `:authority` is already copied to `Host` and `SetServerName`. The error-log token `[hostname "127.0.0.1"]` is `SERVER_ADDR`: Composer passes `127.0.0.1` to `ProcessConnection` because it does not know the destination socket. This exclusion does not change that field. The JSON summary line uses `REQUEST_HEADERS.Host`, which is the authority.

On a chart that does not emit the line yet, this is the same exclusion for `:path` only. It parses on Coraza 3.8.1 with CRS 4.25, and 941120 then no longer matches or denies that thumbnail:

```yaml
postDirectives:
  - SecRuleUpdateTargetByTag OWASP_CRS "!REQUEST_HEADERS::path"
```

One id, when you would rather not retarget every CRS rule:

```yaml
postDirectives:
  - SecRuleUpdateTargetById 920274 "!REQUEST_HEADERS::path"
  - SecRuleUpdateTargetById 941120 "!REQUEST_HEADERS::path"
```

The header key is `:path`, so the target is written with two colons. `!REQUEST_HEADERS::authority`, `!REQUEST_HEADERS::method`, and `!REQUEST_HEADERS::scheme` are the other request pseudo-headers. An Exclusion with `rules.ids: [920274]` and `targets: ["REQUEST_HEADERS::path"]` emits the `!` for you. The `postDirectives` lines above are the same exclusion.

## Rule 921230 and Range requests

CRS **921230** (paranoia 3) matches any `Range` header. Video playback sends `Range`, so a media app at paranoia 3 or 4 should drop that rule:

```yaml
apiVersion: seclang.kubewaf.io/v1alpha1
kind: Exclusion
metadata:
  name: range-requests
spec:
  reason: video playback sends Range
  rules:
    ids: [921230]
```

Name `range-requests` from the WAFPolicy `customRules` or from a RuleSet. The same removal on a SecLangPolicy is `postDirectives: ["SecRuleRemoveById 921230"]`.
