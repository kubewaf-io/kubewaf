# Reading a block

kubeWAF writes one phase-5 SecRule, id `980100`, that logs a single JSON object when `TX:inbound_anomaly_score` reaches `TX:inbound_anomaly_score_threshold`. Composer prints that message from Coraza's error callback. The field names are stable:

| Field | Meaning |
|---|---|
| `event` | `kubewaf.block` or `kubewaf.detect` |
| `action` | `deny` or `detect` |
| `policy` | `namespace/name` of the Protection or SecPolicy |
| `policy_kind` | `Protection` or `SecPolicy` |
| `route` | `namespace/Kind/name` of each target, comma-separated |
| `host` | `Host` header (`:authority`) |
| `method` | HTTP method |
| `path` | URL path |
| `client_ip` | TCP peer Coraza saw (`REMOTE_ADDR`) |
| `score` | inbound anomaly score |
| `threshold` | inbound anomaly threshold |
| `paranoia` | blocking paranoia level |
| `request_id` | `x-request-id`, the same value Envoy puts in the access log |

`rules` (id, short message, matched variable, paranoia) is filled by `internal/blocklog` from the transaction. The SecLang line cannot list rules that match only at runtime. Composer 0.13.0 does not call that formatter. See [upstream-composer-block-logs.md](upstream-composer-block-logs.md).

## Logging knob

`spec.logging.level` on Protection and SecPolicy:

- `Normal` (default) emits `SecDebugLogLevel 0`. Coraza then drops the `key not found in collection` warnings CRS prints when a macro such as `%{tx.942130_matched_var_name}` misses.
- `Debug` emits `SecDebugLogLevel 4`, and those warnings come back.

This does not change Composer's slog/zap wrapper. Stack traces on rule warnings, and warning rules logged at error, are Composer bugs. They are described in the upstream note.

## Session-A false positive

Envoy Gateway's session-persistence cookie `Session-A` is base64 of a small protobuf (the upstream address). At paranoia 2 and above, CRS rule **942340** (SQLi comment / auth-bypass probe) matches `REQUEST_COOKIES:Session-A`. The match adds 5 to the inbound anomaly score. With the default threshold of 5, rule **949110** denies the request. A GET with no body is still labeled `waf_request_body_blocked` by Composer 0.13.0, because phase 2 runs at the end of the headers and the module always uses that reason string for a phase-2 deny.

Exclude the cookie from that rule. On the Protection:

```yaml
apiVersion: waf.kubewaf.io/v1alpha1
kind: Protection
metadata:
  name: immich
  namespace: buttah-cloud-prod
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      name: immich
  crs:
    paranoia: 4
    updateTargets:
      - id: 942340
        remove:
          - REQUEST_COOKIES:Session-A
```

That becomes, after the CRS include and before any removal of the same id:

```
SecRuleUpdateTargetById 942340 "!REQUEST_COOKIES:Session-A"
```

The same line can be placed in `spec.postDirectives` on a Protection or a SecPolicy. `SecRuleUpdateTargetById` must appear before `SecRuleRemoveById` for that id. To drop every rule tagged for the SQLi family instead, use `removeTags: ["attack-sqli"]`, which emits `SecRuleRemoveByTag attack-sqli`. Prefer the single target update: it keeps 942340 for query arguments and form fields.

`SecRuleUpdateTargetByTag` is the same idea for a whole tag, for example in `postDirectives`:

```yaml
postDirectives:
  - 'SecRuleUpdateTargetByTag "attack-sqli" "!REQUEST_COOKIES:Session-A"'
```

Use that only when many SQLi rules match the cookie. It also removes the cookie from rules you may still want.
