# Upstream: Composer block logs

kubeWAF configures Coraza with SecLang. It does not build or wrap the Composer dynamic module. The following behavior is in `tetratelabs/built-on-envoy` `extensions/composer/waf`, image `ghcr.io/tetratelabs/built-on-envoy/composer:0.13.0` (Coraza 3.8.1). Current `main` of that repo has already fixed some of it. The notes below are the issue text to send upstream for anything 0.13.0 still does, and for the summary line `main` still does not print.

## Already different on Composer main

- `extensions/composer/waf/logger/logger.go` sets `DisableStacktrace`. Rule matches logged at Error no longer include the evaluation stack. 0.13.0's `newSlogError` in `extensions/composer/waf/coraza/config.go` logs them as slog errors with a stack.
- `newSlogError` on `main` maps severity `warning` to `Warn`, and notice/info to `Info`. 0.13.0 logged CRS warnings at error.
- `waf.go` `OnRequestHeaders` copies `:authority` into `SetServerName` and the `Host` header. A Coraza log field of `hostname=127.0.0.1` on 0.13.0 is the placeholder destination passed to `ProcessConnection` (`dstIP := "127.0.0.1"`), not the Host header. `main` still passes that placeholder as the server address. Error-log hostname should be the authority (`getServerName(host)`), not `127.0.0.1`.

## Still wrong on main: phase-2 deny reason

`OnRequestHeaders` calls `handleRequestBody` when `endOfStream` is true (a GET with no body). A phase-2 match, including CRS 942340 on a cookie, then calls:

```text
blockRequest(interruption, PhaseRequestBody, "waf_request_body_blocked")
```

Envoy records that string as `response_code_details`. The request had no body. The reason should be `waf_request_headers_blocked` when phase 2 ran only because the headers were complete, or a phase-neutral `waf_blocked`.

`blockRequest` on `main` already sets dynamic metadata `block_rule` and `block_phase` in the WAF metadata namespace. 0.13.0 may not. Access logs can read those keys. They do not replace `response_code_details` unless the reason string passed to `SendLocalResponse` changes. kubeWAF does not own the EnvoyProxy, so it cannot rewrite the access log format. The platform format, once the metadata exists, is:

```text
%DYNAMIC_METADATA(envoy.filters.http.dynamic_modules:block_rule)%
%DYNAMIC_METADATA(envoy.filters.http.dynamic_modules:block_phase)%
```

The namespace string is Composer's `defaultMetadataNamespace`. Confirm it in the module before relying on the token.

## One JSON line per block

kubeWAF emits rule id 980100 in phase 5. Composer runs `ProcessLogging`, so the rule's `msg` is one JSON object. Schema v2 keeps the v1 fields and adds `schema`, `scores` (`pl1`–`pl4`), `families`, and `matches`. `score` is `TX:blocking_inbound_anomaly_score`. CRS 4.25 does not set `TX:inbound_anomaly_score`.

`matches` is the closest SecLang can get to a matched-rule list. A `setvar` appended to CRS detection ids records `id/severity:target`. SecLang cannot iterate `MatchedRules()`, cannot read rule tags, and cannot JSON-escape a message, so `msg` and per-rule paranoia are not on the line. A chain starter can be recorded before the chain fails. Details are in [troubleshooting-blocks.md](troubleshooting-blocks.md).

Please log one JSON object from `blockRequest` (and from the detection path when the engine is DetectionOnly and the score reached the threshold), built from `MatchedRules()`:

- `rules[]`: `id`, `msg`, `variable` (for example `cookie Session-A`), `paranoia` from a `paranoia-level/N` tag
- `host` from `:authority`, not the ProcessConnection server address
- `request_id` from `x-request-id`
- `response_code_details`: `waf_blocked` plus the rule id, not `waf_request_body_blocked`, when the match was a header or cookie in phase 2

`internal/blocklog.FromTransaction` can still build `rules[]` with `msg` and paranoia from the transaction. Composer does not call it. The line it prints is the SecLang object. `matches` below is url-encoded `942340/critical:REQUEST_COOKIES:Session-A~`:

```json
{"schema":"v2","event":"kubewaf.block","action":"deny","policy":"buttah-cloud-prod/immich","policy_kind":"Protection","route":"buttah-cloud-prod/HTTPRoute/immich","host":"photos.buttah.cloud","method":"GET","path":"/immich","client_ip":"203.0.113.10","score":"5","threshold":"5","paranoia":"2","request_id":"req-session-a","scores":{"pl1":"0","pl2":"5","pl3":"0","pl4":"0"},"families":{"sqli":"5","xss":"0","rfi":"0","lfi":"0","rce":"0","php":"0","protocol":"0","session":"0"},"matches":"%2e942340%2fcritical%3aREQUEST%5fCOOKIES%3aSession%2dA%7e","matches_truncated":"0"}
```

No stack trace. CRS severity warning stays at warn.

## HTTP/2 pseudo-headers are copied into REQUEST_HEADERS

Confirmed in Composer `extensions/composer/v0.13.0` and on current `main`. kubeWAF never calls `AddRequestHeader`. `OnRequestHeaders` already reads `:authority`, `:method`, `:path`, and `:scheme` for the URI, then copies every header again:

```go
headerMap := headers.GetAll()
for _, header := range headerMap {
    p.txContext.AddRequestHeader(header[0].ToString(), header[1].ToString())
}
```

`:path` therefore becomes `REQUEST_HEADERS::path`. Phase 2 runs from `OnRequestHeaders` when `endOfStream` is set (`handleRequestBody`, `waf.go` 251 and 655), so the match is recorded in `ProcessRequestBody` even for a GET with no body.

CRS 4.25 rule 941120 (paranoia 1, XSS event handler) inspects `REQUEST_HEADERS` and matches a thumbnail query whose cache key starts with `on` (`c=onUJHghWlwdoiIiHeIWHeGiIJZBvBLg=`). An `ARGS:c` exclusion does not cover the raw URL. CRS 920274 (paranoia 4) matches `?`, `&`, and `=` in the same value and blocks Immich's websocket. The response loop does the same with `:status`.

Skip names that start with `:` in both loops. `:authority` is already passed to `AddRequestHeader("Host", host)` and `SetServerName`. Do not copy it a second time as a header named `:authority`. Map that same host into the value Coraza prints as hostname: pass it to `ProcessConnection` as the server address instead of the hard-coded `127.0.0.1`, or teach Coraza to print `SERVER_NAME` there. Do not let a hostname string satisfy `SERVER_ADDR` IP operators.

kubeWAF currently appends `SecRuleUpdateTargetByTag OWASP_CRS "!REQUEST_HEADERS::path|!REQUEST_HEADERS::authority|!REQUEST_HEADERS::method|!REQUEST_HEADERS::scheme"` after the CRS include. That is a stand-in for this skip on Composer 0.13.0. It does not fix `[hostname "127.0.0.1"]`.

```go
for _, header := range headerMap {
    name := header[0].ToString()
    if strings.HasPrefix(name, ":") {
        continue
    }
    p.txContext.AddRequestHeader(name, header[1].ToString())
}
```

Use the same skip before `AddResponseHeader`. Keep the separate read of `:status` for the response code.

## `[hostname "127.0.0.1"]` is SERVER_ADDR, not the Host header

Coraza's error log prints `ServerIPAddress`, which `ProcessConnection` sets from its server argument (`internal/corazarules/rule_match.go`). Composer sets that argument to `127.0.0.1` with the comment "Destination is not known". `SetServerName(getServerName(:authority))` already runs and fills `SERVER_NAME`. It does not change the hostname token in the error log.

Preferred fix in Coraza: print `SERVER_NAME` in that field when it is set. Until then, Composer should not invent a loopback destination. If the local socket is unknown, pass the authority host (and its port when `:authority` has one) so the log shows `photos.buttah.cloud` instead of `127.0.0.1`. Do not use that string as an IP match target for `SERVER_ADDR` rules; a Coraza log change is the cleaner of the two.
