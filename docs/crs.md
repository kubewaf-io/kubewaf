# CRS setup

`seclang.kubewaf.io/v1alpha1` `CRS` holds `CRSSpec`. A RuleSet names the object, and a Protection selects that RuleSet. Each field is one variable from CRS 4.25 `crs-setup.conf.example`, checked against `rules/REQUEST-901-INITIALIZATION.conf`. An unset field keeps the CRS default and is not emitted. Set fields are `setvar` actions on the same phase-1 `SecAction` (id 900991) that runs after `Include @crs-setup.conf` and before `Include @owasp_crs`. A Protection with no `CRS` object emits paranoia 1 and leaves the other variables at the CRS defaults.

`tx.executing_paranoia_level` is not a CRS 4.25 variable, so there is no `executingParanoia` field. `tx.crs_setup_version` stays inside the embedded `@crs-setup.conf` and is not a user field. CRS 4.25 has no static-extensions variable.

Values are single tokens. The CRD patterns and `compile.ValidateCRSSpec` reject quotes, newlines, commas, and spaces inside an entry so a value cannot add another SecLang action.

## Fields

| Field | tx variable | CRS 4.25 default | Emitted form |
| --- | --- | --- | --- |
| `paranoia` | `tx.blocking_paranoia_level` | 1 | always, 1-4 |
| `detectionParanoia` | `tx.detection_paranoia_level` | same as paranoia | always; must be >= paranoia |
| `inboundAnomalyThreshold` | `tx.inbound_anomaly_score_threshold` | 5 | when set |
| `outboundAnomalyThreshold` | `tx.outbound_anomaly_score_threshold` | 4 | when set |
| `anomalyScores.critical` | `tx.critical_anomaly_score` | 5 | when set, 1-100 |
| `anomalyScores.error` | `tx.error_anomaly_score` | 4 | when set, 1-100 |
| `anomalyScores.warning` | `tx.warning_anomaly_score` | 3 | when set, 1-100 |
| `anomalyScores.notice` | `tx.notice_anomaly_score` | 2 | when set, 1-100 |
| `earlyBlocking` | `tx.early_blocking` | 0 | `1` or `0` when set |
| `samplingPercentage` | `tx.sampling_percentage` | 100 | when set, 1-100 |
| `reportingLevel` | `tx.reporting_level` | 4 | when set, 0-5 |
| `allowedMethods` | `tx.allowed_methods` | `GET HEAD POST OPTIONS` | space-joined, max 16 |
| `allowedRequestContentTypes` | `tx.allowed_request_content_type` | the six CRS types, pipe-wrapped | `\|type\| \|type\|`, max 16 |
| `allowedRequestContentTypeCharsets` | `tx.allowed_request_content_type_charset` | `utf-8`, `iso-8859-1`, `iso-8859-15`, `windows-1252` | `\|charset\| \|charset\|`, max 8 |
| `allowedHTTPVersions` | `tx.allowed_http_versions` | `HTTP/1.0 HTTP/1.1 HTTP/2 HTTP/2.0 HTTP/3 HTTP/3.0` | space-joined, max 8 |
| `restrictedExtensions` | `tx.restricted_extensions` | the CRS 901 list (`.bak/` and the rest) | entry `bak` becomes `.bak/`, max 128 |
| `restrictedHeadersBasic` | `tx.restricted_headers_basic` | the CRS 901 list (`/proxy/` and the rest) | entry `proxy` becomes `/proxy/`, max 32 |
| `restrictedHeadersExtended` | `tx.restricted_headers_extended` | `/accept-charset/` | same `/name/` form, max 32 |
| `argLimits.maxNumArgs` | `tx.max_num_args` | unset (unlimited). Example 255 | when set |
| `argLimits.argNameLength` | `tx.arg_name_length` | unset. Example 100 | when set |
| `argLimits.argLength` | `tx.arg_length` | unset. Example 400 | when set |
| `argLimits.totalArgLength` | `tx.total_arg_length` | unset. Example 64000 | when set |
| `fileLimits.maxFileSize` | `tx.max_file_size` | unset. Example 1048576 | when set |
| `fileLimits.combinedFileSizes` | `tx.combined_file_sizes` | unset. Example 1048576 | when set |
| `validateUTF8Encoding` | `tx.crs_validate_utf8_encoding` | 0 | `1` or `0` when set |
| `enforceBodyprocURLEncoded` | `tx.enforce_bodyproc_urlencoded` | 0 | `1` or `0` when set |
| `allowMethodOverrideParameter` | `tx.allow_method_override_parameter` | 0 | `1` or `0` when set |
| `enableDefaultCollections` | `tx.enable_default_collections` | unset (collections stay off) | `1` or `0` when set |
| `skipResponseAnalysis` | `tx.crs_skip_response_analysis` | 0 | `1` or `0` when set |

## Score

Looser than the CRS default costs points. Stricter costs nothing. The numbers live in `internal/score.Weights`.

| Setting | Cost |
| --- | --- |
| Inbound threshold above 5, or outbound above 4 | 1-5 over: -2. 6-15 over: -5. More: -10. Inbound 6-10 is -2, 11-20 is -5, above 20 is -10 |
| `samplingPercentage` below 100 | `-(100-p)/10`, rounded half-up |
| `TRACE` or `CONNECT` in `allowedMethods` | -3 each. `PUT`, `DELETE`, and `PATCH` cost nothing |
| `restrictedExtensions` or either header list missing CRS defaults | -1 per omitted entry, capped at -5. Unset keeps the CRS list and costs nothing |
| Argument or file limit above the crs-setup example | -1 per field |
| Anomaly score below the CRS default | -2 per severity |
| `skipResponseAnalysis: true` | -5 |
| `allowMethodOverrideParameter: true` | -3 |
| `earlyBlocking`, `validateUTF8Encoding`, `enforceBodyprocURLEncoded`, `reportingLevel`, `enableDefaultCollections` | 0. Early blocking and UTF-8 checks are stricter than the default. Reporting does not change blocking |

## Example

```yaml
apiVersion: seclang.kubewaf.io/v1alpha1
kind: CRS
metadata:
  name: immich-crs
  namespace: buttah-cloud-prod
spec:
  paranoia: 4
  detectionParanoia: 4
  inboundAnomalyThreshold: 5
  anomalyScores:
    critical: 5
  earlyBlocking: true
  samplingPercentage: 100
  allowedMethods: ["GET", "HEAD", "POST", "OPTIONS", "PUT"]
  allowedRequestContentTypes: ["application/json"]
  restrictedExtensions: ["bak", "sql"]
  argLimits:
    maxNumArgs: 255
  validateUTF8Encoding: true
```

`earlyBlocking: true` emits `setvar:tx.early_blocking=1`. `restrictedExtensions: ["bak"]` emits `setvar:tx.restricted_extensions=.bak/`. The extension list is shorter than CRS 901, so the score charges the capped omission. `PUT` is allowed and is not a scored method.
