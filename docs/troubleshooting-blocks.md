# Reading a block

kubeWAF writes phase-5 SecLang, rule id `980100`, when the inbound anomaly score reaches `TX:inbound_anomaly_score_threshold`. Composer prints that message from Coraza's error callback. Coraza keeps 280 bytes of `msg` (v3.8.1 and v3.8.2), so schema `v2` is several JSON objects with a `part` number. `internal/blocklog.Join` puts them back into one summary. A line with no `schema` is v1.

The summary directives escape `"` as `\"` inside the double-quoted action argument. Coraza v3.8.2 ends that argument at the first raw quote and turns `\"` back into `"`, so the callback receives JSON. Composer 0.13.0 embeds Coraza v3.8.1, which stores the backslashes. `Parse` and `Join` accept that form. `%{rule.severity}` in `matches` is the severity number on v3.8.2 (`2` for critical) and the name on v3.8.1.

| Field | Meaning |
|---|---|
| `schema` | `v2`. Absent on older lines |
| `event` | `kubewaf.block` or `kubewaf.detect` |
| `action` | `deny` or `detect` |
| `policy` | `namespace/name` of the WAFPolicy |
| `policy_kind` | `WAFPolicy` |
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

`spec.logging.level` on WAFPolicy:

- `Normal` (default) emits `SecDebugLogLevel 0`. Coraza then drops the `key not found in collection` warnings CRS prints when a macro such as `%{tx.942130_matched_var_name}` misses.
- `Debug` emits `SecDebugLogLevel 4`, and those warnings come back.

This does not change Composer's slog/zap wrapper. Stack traces on rule warnings, and warning rules logged at error, are Composer bugs. They are described in the upstream note.

`spec.logging.audit` needs composer 0.18 or newer. Unset, or `engine: Off`, emits no `SecAudit*` directives. `RelevantOnly` or `On` emits `SecAuditEngine` and `SecAuditLogType envoy`, which writes `waf-audit` lines on Envoy's application log. `parts` is optional `SecAuditLogParts` and may use only `A`, `H`, `K`, and `Z`. With `RelevantOnly`, kubeWAF leaves `@coraza.conf`'s `SecAuditLogRelevantStatus` (`400-419` and `500-519`). A matched rule with the default `auditlog` action still marks the transaction. Raw `SecAudit*` in an Include, RuleSet, or Exclusion body is rejected.

`spec.metrics.ruleMatches` emits `metrics.rule_matches` and turns on `waf_rule_matched`. `spec.metrics.matchedRulesMetadata` emits `metadata.matched_rules`. Both default false and are omitted from the filter JSON when unset, so composer 0.13 and 0.16 keep the previous config. `metrics.authority_label` stays `route_name`.

## Session-A false positive

Envoy Gateway's session-persistence cookie `Session-A` is base64 of a small protobuf (the upstream address). At paranoia 2 and above, CRS rule **942340** (SQLi comment / auth-bypass probe) matches `REQUEST_COOKIES:Session-A`. The match adds 5 to the inbound anomaly score. With the default threshold of 5, rule **949110** denies the request. A GET with no body is still labeled `waf_request_body_blocked` by Composer 0.13.0, because phase 2 runs at the end of the headers and the module always uses that reason string for a phase-2 deny.

Exclude the cookie from that rule with an Exclusion. A WAFPolicy names it from `customRules`, or a RuleSet does:

```yaml
apiVersion: waf.kubewaf.io/v1alpha1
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

An Exclusion with `rules.ids: [942340]` and `targets: ["REQUEST_COOKIES:Session-A"]` emits that line. `SecRuleUpdateTargetById` must appear before `SecRuleRemoveById` for that id. To drop every rule tagged for the SQLi family instead, use an Exclusion with `rules.tags: ["attack-sqli"]` and no targets, which emits `SecRuleRemoveByTag attack-sqli`. Prefer the single target update: it keeps 942340 for query arguments and form fields.

Use a tag Exclusion only when many SQLi rules match the cookie. It also removes the cookie from rules you may still want. An update that follows a removal of the same id is rejected.

## HTTP/2 pseudo-headers

Composer 0.13.0 copies every Envoy header into Coraza, including the HTTP/2 pseudo-headers `:path`, `:authority`, `:method`, and `:scheme`. Those are not request headers. ModSecurity, nginx, and coraza-proxy-wasm do not expose them as `REQUEST_HEADERS`. kubeWAF does not add them; the loop is `OnRequestHeaders` in `extensions/composer/waf/waf.go` (`headers.GetAll()` then `AddRequestHeader`). Phase 2 then runs from that same function when the headers end the stream (`handleRequestBody` at `waf.go` 251 and 655), so a bodyless GET is still scored in phase 2. The response loop copies `:status` the same way.

CRS 4.25 rule **941120** (paranoia 1, XSS event handler) inspects the whole `REQUEST_HEADERS` collection. A thumbnail URL whose cache key starts with `on` matches `=on...=&` in `:path`:

```text
/api/assets/<id>/thumbnail?size=thumbnail&c=onUJHghWlwdoiIiHeIWHeGiIJZBvBLg=&edited=true
```

The logged variable is `REQUEST_HEADERS::path`. Excluding `ARGS:c` does not cover that copy of the raw URL. The argument value itself does not match 941120: the `=` before `on` is the query separator, not part of `ARGS:c`. At paranoia 4, rule **920274** matches `?`, `&`, and `=` in the same header and blocks Immich's websocket (`/api/socket.io/?EIO=4&transport=websocket`, `/api/memories?order=desc&page=1&size=250`).

kubeWAF appends this after `Include @owasp_crs/*.conf`:

```text
SecRuleUpdateTargetByTag OWASP_CRS "!REQUEST_HEADERS::path|!REQUEST_HEADERS::authority|!REQUEST_HEADERS::method|!REQUEST_HEADERS::scheme"
```

That is the skip until Composer stops copying `:`-prefixed names. Ordinary headers stay in the rules. `:authority` is already copied to `Host` and `SetServerName`. The error-log token `[hostname "127.0.0.1"]` is `SERVER_ADDR`: Composer passes `127.0.0.1` to `ProcessConnection` because it does not know the destination socket. This exclusion does not change that field. The JSON summary line records the host after encoding. The header value is not copied into the line as the client sent it.

The header key is `:path`, so the target is written with two colons. `!REQUEST_HEADERS::authority`, `!REQUEST_HEADERS::method`, and `!REQUEST_HEADERS::scheme` are the other request pseudo-headers. An Exclusion with `rules.ids: [920274]` and `targets: ["REQUEST_HEADERS::path"]` emits the `!` for you.

## Rule 921230 and Range requests

CRS **921230** (paranoia 3) matches any `Range` header. Video playback sends `Range`, so a media app at paranoia 3 or 4 should drop that rule:

```yaml
apiVersion: waf.kubewaf.io/v1alpha1
kind: Exclusion
metadata:
  name: range-requests
spec:
  reason: video playback sends Range
  rules:
    ids: [921230]
```

Name `range-requests` from the WAFPolicy `customRules` or from a RuleSet.
