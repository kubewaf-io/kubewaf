# Block totals on Protection and SecPolicy status

This is a design, not an implementation. The operator cannot see a blocked request. Composer evaluates it inside the Envoy process. kubeWAF does not create or edit an EnvoyProxy, and it does not run an Envoy control plane. Nothing in the current SecLang bundle or EnvoyExtensionPolicy carries per-request match data back to the operator.

## What status would show

If a feed existed, both Protection and SecPolicy status would grow a list, capped and windowed:

```yaml
status:
  blockedRules:
    - ruleID: "942340"
      msg: "Detects SQL comment termination"
      variable: "cookie Session-A"
      count: 12
      window: 15m
      exclusion: 'SecRuleUpdateTargetById 942340 "!REQUEST_COOKIES:Session-A"'
```

`exclusion` is a suggestion, not applied config. The operator would also emit one Kubernetes Event per rule id per window, type Warning, reason `Blocked`, so a burst of the same cookie does not write an event per request.

`variable` is required for a useful exclusion. A counter of rule ids is not enough: 942340 on `ARGS` and 942340 on `REQUEST_COOKIES:Session-A` need different directives.

## Ways the operator could learn this

| Feed | What it contains | What it costs | Fits the constraint |
|---|---|---|---|
| Envoy access log / ALS | Full request, dynamic metadata (`block_rule`, `block_phase`), and, if Composer adds it, the JSON summary | The platform must point Envoy at a listener the operator serves, or at a collector the operator reads. That is EnvoyProxy access-log config. | No. kubeWAF must not own that config. A platform-run collector is new infrastructure. |
| Admin `/stats` or Prometheus on the proxy | Composer's `RecordBlockedByRule` counters: rule id, phase, authority | The operator scrapes every Envoy pod, or Prometheus. Counters have no matched variable and no message. | Scraping is possible without writing an EnvoyProxy, and it is still a new client, a network policy, and a stats parser. It cannot suggest `!REQUEST_COOKIES:Session-A`. |
| Shared volume or socket for the Coraza audit log | Every match, if `SecAuditEngine` is on and Composer writes the audit log to a file the operator mounts | The platform pod spec has to mount that file. Audit logs are large. | No. The platform owns the pod. |
| Status written by an in-module call back to the Kubernetes API | Exact summary | Composer would need a kubeconfig and write RBAC. That puts the data plane on the API server. | No. |

## Decision

Do not add `blockedRules` to the CRD until one of those feeds exists. An empty list would look like "nothing was blocked" while Envoy is denying traffic.

The smallest feed that can fill the API above is the JSON summary from Composer (`docs/upstream-composer-block-logs.md`) delivered on a path the platform already operates, such as the Envoy access log they already collect. kubeWAF would then tail or receive that log. That receiver is a new component and is out of scope here. Rule-id metrics alone are not worth a status field, because the exclusion hint would be a guess.

Events have the same dependency. There is nothing honest to rate-limit until the match stream exists.
