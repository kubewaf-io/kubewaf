#!/usr/bin/env bash
# Kind e2e for the v1alpha1 operator. Prints the HTTP codes it observes.
# Requires docker, kind, kubectl, helm, and a checkout of this repo.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
mkdir -p "$ROOT/bin"
CLUSTER="${KIND_CLUSTER:-kubewaf-v1a1}"
# renovate: datasource=docker depName=kindest/node versioning=docker
NODE_IMAGE="${KIND_NODE_IMAGE:-kindest/node:v1.37.0}"
# renovate: datasource=github-releases depName=envoyproxy/gateway
EG_VERSION="${EG_VERSION:-v1.10.1}"
# renovate: datasource=docker depName=ghcr.io/tetratelabs/built-on-envoy/composer versioning=docker
COMPOSER_VERSION="${COMPOSER_VERSION:-0.16.0}"
OPERATOR_IMAGE="${OPERATOR_IMAGE:-kubewaf-operator:dev}"
KEEP="${E2E_KEEP:-false}"

log() { printf '== %s\n' "$*"; }
die() {
  printf 'FAIL: %s\n' "$*" >&2
  kubectl get wafpolicy,secrule,include -A -o wide 2>/dev/null || true
  kubectl get cm -n envoy-gateway-system kubewaf-seclang -o jsonpath='version={.data.kubewaf-version}{"\n"}' 2>/dev/null || true
  kubectl get cm -n envoy-gateway-system kubewaf-seclang-seen -o yaml 2>/dev/null || true
  kubectl get cm -n envoy-gateway-system kubewaf-seclang -o jsonpath='{range $k,$v := .data}{"--- "}{$k}{"\n"}{$v}{"\n"}{end}' 2>/dev/null || true
  kubectl logs -n kubewaf-system -l app.kubernetes.io/name=kubewaf --tail=80 2>/dev/null || true
  kubectl logs -n envoy-gateway-system -l gateway.envoyproxy.io/owning-gateway-name=eg -c envoy --tail=30 2>/dev/null || true
  exit 1
}

cleanup() {
  if [[ "$KEEP" != "true" ]]; then
    kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

need() { command -v "$1" >/dev/null || die "missing $1"; }
need docker
need kind
need kubectl
need helm
need go
need curl

log "kind cluster $CLUSTER on $NODE_IMAGE"
# nftables: this kernel has no xt_statistic, so kube-proxy iptables never
# programs ClusterIP (webhook dials time out, Envoy has no listeners). Kind
# on GitHub-hosted runners accepts the same mode.
if ! kind get clusters | grep -qx "$CLUSTER"; then
  cat >"$ROOT/bin/kind-v1alpha1.yaml" <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  kubeProxyMode: nftables
nodes:
  - role: control-plane
    image: ${NODE_IMAGE}
EOF
  kind create cluster --name "$CLUSTER" --config "$ROOT/bin/kind-v1alpha1.yaml"
fi
kubectl config use-context "kind-$CLUSTER"

load() {
  local img="$1"
  docker pull --platform linux/amd64 "$img" || docker pull "$img"
  python3 "$ROOT/test/e2e/v1alpha1/load_image.py" "$img" "$CLUSTER"
}

log "build operator and composer-cp"
CGO_ENABLED=0 GOOS=linux GOARCH="$(go env GOARCH)" go build -o "$ROOT/bin/operator" "$ROOT/cmd/operator"
docker build -t "$OPERATOR_IMAGE" -f "$ROOT/Dockerfile.operator" "$ROOT/bin"
python3 "$ROOT/test/e2e/v1alpha1/load_image.py" "$OPERATOR_IMAGE" "$CLUSTER"

cat >"$ROOT/bin/Dockerfile.composer-cp" <<EOF
FROM ghcr.io/tetratelabs/built-on-envoy/composer:${COMPOSER_VERSION} AS src
FROM busybox:1.36
COPY --from=src /libcomposer.so /libcomposer.so
ENTRYPOINT ["cp", "/libcomposer.so", "/modules/libcomposer.so"]
EOF
docker build -t "composer-cp:${COMPOSER_VERSION}" -f "$ROOT/bin/Dockerfile.composer-cp" "$ROOT/bin"
python3 "$ROOT/test/e2e/v1alpha1/load_image.py" "composer-cp:${COMPOSER_VERSION}" "$CLUSTER"
load docker.io/envoyproxy/gateway:${EG_VERSION}
load docker.io/envoyproxy/envoy:distroless-v1.40.2

log "install Envoy Gateway ${EG_VERSION}"
helm upgrade --install eg oci://docker.io/envoyproxy/gateway-helm \
  --version "$EG_VERSION" --namespace envoy-gateway-system --create-namespace \
  --wait --timeout 10m

QUICK="$ROOT/bin/eg-quickstart.yaml"
curl -fsSL -o "$QUICK" "https://github.com/envoyproxy/gateway/releases/download/${EG_VERSION}/quickstart.yaml"
# Preload backend images referenced by the quickstart.
grep -Eo 'image:[[:space:]]*[^[:space:]]+' "$QUICK" | awk '{print $2}' | sort -u | while read -r img; do
  load "$img" || true
done
kubectl apply -f "$QUICK"
kubectl wait --for=condition=Available deployment/backend -n default --timeout=180s || true

log "platform EnvoyProxy and Gateway parametersRef"
kubectl apply -f "$ROOT/config/samples/envoygateway/platform-envoyproxy.yaml"
kubectl patch gateway eg -n default --type merge -p '{"spec":{"infrastructure":{"parametersRef":{"group":"gateway.envoyproxy.io","kind":"EnvoyProxy","name":"platform"}}}}'
PROXY_BEFORE="$(kubectl get envoyproxy platform -n default -o jsonpath='{.spec}')"
GW_BEFORE="$(kubectl get gateway eg -n default -o jsonpath='{.spec.infrastructure.parametersRef}')"

# Kind has no load balancer. Give the Envoy service the node IP so the Gateway is programmed.
NODE_IP="$(docker inspect -f '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${CLUSTER}-control-plane")"
for _ in $(seq 1 60); do
  SVC="$(kubectl get svc -n envoy-gateway-system -l gateway.envoyproxy.io/owning-gateway-name=eg -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
  [[ -n "$SVC" ]] && break
  sleep 5
done
[[ -n "${SVC:-}" ]] || die "envoy service for Gateway eg did not appear"
kubectl patch svc "$SVC" -n envoy-gateway-system --subresource=status --type merge \
  -p '{"status":{"loadBalancer":{"ingress":[{"ip":"'"$NODE_IP"'"}]}}}' || true

log "install kubeWAF v1alpha1 chart"
helm upgrade --install kubewaf "$ROOT/charts/kubewaf" \
  --namespace kubewaf-system --create-namespace \
  --set image.repository="${OPERATOR_IMAGE%:*}" \
  --set image.tag="${OPERATOR_IMAGE##*:}" \
  --set image.pullPolicy=IfNotPresent \
  --wait --timeout 5m

kubectl rollout status deployment/kubewaf -n kubewaf-system --timeout=180s
apply_ok=false
for _ in $(seq 1 12); do
  if kubectl apply -f "$ROOT/test/e2e/v1alpha1/block-sqlmap.yaml"; then
    apply_ok=true
    break
  fi
  kubectl get pods -n kubewaf-system -o wide || true
  kubectl logs -n kubewaf-system -l app.kubernetes.io/name=kubewaf --tail=80 || true
  sleep 5
done
[[ "$apply_ok" == "true" ]] || die "SecRule/WAFPolicy were not admitted"
kubectl wait --for=condition=Ready secrule/block-sqlmap -n default --timeout=120s
dump_attach() {
  kubectl get wafpolicy edge -n default -o yaml || true
  kubectl get envoyextensionpolicy -A -o yaml || true
  kubectl get pods -A -o wide || true
  kubectl logs -n kubewaf-system -l app.kubernetes.io/name=kubewaf --tail=160 || true
  kubectl logs -n envoy-gateway-system -l gateway.envoyproxy.io/owning-gateway-name=eg -c envoy --tail=80 || true
}
ready=false
for _ in $(seq 1 48); do
  line="$(kubectl get wafpolicy edge -n default -o jsonpath='{range .status.conditions[*]}{.type}={.status}/{.reason} {.message}{" | "}{end}' 2>/dev/null || true)"
  log "wafpolicy $line"
  # Match the Ready condition only. EngineReady=True/Ready also contains Ready=True.
  if [[ " $line" == *" Ready=True/"* ]]; then
    ready=true
    break
  fi
  sleep 5
done
if [[ "$ready" != "true" ]]; then
  dump_attach
  die "wafpolicy edge did not become Ready"
fi
kubectl get envoyextensionpolicy kubewaf-p-edge -n default -o yaml || true

NODEPORT="$(kubectl get svc "$SVC" -n envoy-gateway-system -o jsonpath='{.spec.ports[0].nodePort}')"
probe() {
  local code
  code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 \
    -H 'Host: www.example.com' "$@" "http://${NODE_IP}:${NODEPORT}/" 2>/dev/null || true)"
  if [[ "$code" =~ ^[0-9]{3}$ ]]; then
    printf '%s\n' "$code"
  else
    printf '000\n'
  fi
}

CLEAN=""
SQLMAP=""
MARKER=""
for _ in $(seq 1 30); do
  CLEAN="$(probe)"
  SQLMAP="$(probe -H 'User-Agent: sqlmap/1.0')"
  MARKER="$(probe -H 'User-Agent: kwmarker/1.0')"
  log "probe clean=$CLEAN sqlmap=$SQLMAP marker=$MARKER"
  [[ "$CLEAN" == "200" && "$SQLMAP" == "403" && "$MARKER" == "403" ]] && break
  sleep 5
done
[[ "$CLEAN" == "200" && "$SQLMAP" == "403" && "$MARKER" == "403" ]] || die "want clean 200, sqlmap 403, and kwmarker 403, got $CLEAN $SQLMAP $MARKER"

log "no operator services on 18001 18002 5005"
if kubectl get svc -n kubewaf-system -o json | grep -E '"port": (18001|18002|5005)' >/dev/null; then
  die "operator namespace still exposes 18001, 18002, or 5005"
fi

PROXY_AFTER="$(kubectl get envoyproxy platform -n default -o jsonpath='{.spec}')"
GW_AFTER="$(kubectl get gateway eg -n default -o jsonpath='{.spec.infrastructure.parametersRef}')"
[[ "$PROXY_BEFORE" == "$PROXY_AFTER" ]] || die "EnvoyProxy spec changed"
[[ "$GW_BEFORE" == "$GW_AFTER" ]] || die "Gateway parametersRef changed"

log "edit the rule and expect the new match without restarting Envoy"
edit_started=$(date +%s)
kubectl patch secrule block-sqlmap -n default --type=json \
  -p '[{"op":"replace","path":"/spec/chain/0/operator/value","value":"(?i)kwother"}]'
EDITED_MARKER=""
EDITED_OTHER=""
for _ in $(seq 1 60); do
  EDITED_MARKER="$(probe -H 'User-Agent: kwmarker/1.0')"
  EDITED_OTHER="$(probe -H 'User-Agent: kwother/1.0')"
  log "probe after edit marker=$EDITED_MARKER other=$EDITED_OTHER"
  [[ "$EDITED_MARKER" == "200" && "$EDITED_OTHER" == "403" ]] && break
  sleep 2
done
edit_seconds=$(( $(date +%s) - edit_started ))
log "edit applied in ${edit_seconds}s"
[[ "$EDITED_MARKER" == "200" && "$EDITED_OTHER" == "403" ]] || die "want kwmarker 200 and kwother 403 after edit, got $EDITED_MARKER and $EDITED_OTHER"

log "delete WAFPolicy and expect the edited rule to stop blocking"
kubectl delete wafpolicy edge -n default --wait=true
for _ in $(seq 1 30); do
  if ! kubectl get envoyextensionpolicy kubewaf-p-edge -n default >/dev/null 2>&1; then
    break
  fi
  sleep 2
done
kubectl get envoyextensionpolicy kubewaf-p-edge -n default >/dev/null 2>&1 && die "EnvoyExtensionPolicy was not deleted"
AFTER_DELETE=""
for _ in $(seq 1 30); do
  AFTER_DELETE="$(probe -H 'User-Agent: kwother/1.0')"
  log "probe after delete other=$AFTER_DELETE"
  [[ "$AFTER_DELETE" == "200" ]] && break
  sleep 5
done
[[ "$AFTER_DELETE" == "200" ]] || die "want kwother 200 after delete, got $AFTER_DELETE"

log "restore the sqlmap rule and attach it with WAFPolicy"
kubectl patch secrule block-sqlmap -n default --type=json \
  -p '[{"op":"replace","path":"/spec/chain/0/operator/value","value":"(?i)sqlmap"}]'
for _ in $(seq 1 30); do
  lang="$(kubectl get secrule block-sqlmap -n default -o jsonpath='{.status.secLang}' 2>/dev/null || true)"
  [[ "$lang" == *sqlmap* ]] && break
  sleep 1
done
[[ "$lang" == *sqlmap* ]] || die "SecRule did not compile the restored sqlmap operator"
kubectl apply -f "$ROOT/test/e2e/v1alpha1/wafpolicy.yaml"
prot_ready=false
for _ in $(seq 1 48); do
  line="$(kubectl get wafpolicy edge -n default -o jsonpath='{range .status.conditions[*]}{.type}={.status}/{.reason} {.message}{" | "}{end}' 2>/dev/null || true)"
  log "wafpolicy $line"
  if [[ " $line" == *" Ready=True/"* ]]; then
    prot_ready=true
    break
  fi
  sleep 5
done
if [[ "$prot_ready" != "true" ]]; then
  kubectl get wafpolicy edge -n default -o yaml || true
  kubectl logs -n kubewaf-system -l app.kubernetes.io/name=kubewaf --tail=160 || true
  die "wafpolicy edge did not become Ready"
fi
PROT_CLEAN=""
PROT_ATTACK=""
for _ in $(seq 1 30); do
  PROT_CLEAN="$(probe)"
  PROT_ATTACK="$(probe -H 'User-Agent: sqlmap/1.0')"
  log "probe wafpolicy clean=$PROT_CLEAN sqlmap=$PROT_ATTACK"
  [[ "$PROT_CLEAN" == "200" && "$PROT_ATTACK" == "403" ]] && break
  sleep 5
done
[[ "$PROT_CLEAN" == "200" && "$PROT_ATTACK" == "403" ]] || die "want wafpolicy clean 200 and sqlmap 403, got $PROT_CLEAN and $PROT_ATTACK"
kubectl delete wafpolicy edge -n default --wait=true
for _ in $(seq 1 30); do
  if ! kubectl get envoyextensionpolicy kubewaf-p-edge -n default >/dev/null 2>&1; then
    break
  fi
  sleep 2
done
kubectl get envoyextensionpolicy kubewaf-p-edge -n default >/dev/null 2>&1 && die "WAFPolicy EnvoyExtensionPolicy was not deleted"
PROT_AFTER=""
for _ in $(seq 1 30); do
  PROT_AFTER="$(probe -H 'User-Agent: sqlmap/1.0')"
  log "probe after wafpolicy delete sqlmap=$PROT_AFTER"
  [[ "$PROT_AFTER" == "200" ]] && break
  sleep 5
done
[[ "$PROT_AFTER" == "200" ]] || die "want sqlmap 200 after wafpolicy delete, got $PROT_AFTER"

log "DetectionOnly programs and does not block"
kubectl apply -f "$ROOT/test/e2e/v1alpha1/wafpolicy-detection.yaml"
det_ready=false
for _ in $(seq 1 48); do
  line="$(kubectl get wafpolicy edge -n default -o jsonpath='{range .status.conditions[*]}{.type}={.status}/{.reason} {.message}{" | "}{end}' 2>/dev/null || true)"
  log "detection $line"
  if [[ " $line" == *" Programmed=True/"* ]]; then
    det_ready=true
    break
  fi
  sleep 5
done
[[ "$det_ready" == "true" ]] || die "DetectionOnly wafpolicy was not Programmed"
DET=""
for _ in $(seq 1 30); do
  DET="$(probe -H 'User-Agent: sqlmap/1.0')"
  log "probe detection sqlmap=$DET"
  [[ "$DET" == "200" ]] && break
  sleep 5
done
[[ "$DET" == "200" ]] || die "want DetectionOnly sqlmap 200, got $DET"
# Envoy writes the error log after the response. Poll until the line shows up.
# grep -q would close kubectl's pipe early, and pipefail would hide the match.
logged=false
for _ in $(seq 1 20); do
  probe -H 'User-Agent: sqlmap/1.0' >/dev/null || true
  logs="$(kubectl logs -n envoy-gateway-system -l gateway.envoyproxy.io/owning-gateway-name=eg -c envoy --tail=400 2>/dev/null || true)"
  if [[ "$logs" == *kubewaf.detect* ]]; then
    logged=true
    break
  fi
  sleep 3
done
if [[ "$logged" != "true" ]]; then
  printf '%s\n' "$logs" | grep -E 'kubewaf|980100' || true
  die "DetectionOnly did not log kubewaf.detect"
fi
kubectl delete wafpolicy edge -n default --wait=true

log "cross-namespace RuleSet: Same is denied, Selector on metadata.name is allowed"
kubectl apply -f "$ROOT/test/e2e/v1alpha1/cross-namespace.yaml"
denied=false
for _ in $(seq 1 36); do
  line="$(kubectl get wafpolicy cross -n default -o jsonpath='{range .status.conditions[*]}{.type}={.status}/{.reason} {.message}{" | "}{end}' 2>/dev/null || true)"
  log "cross denied $line"
  if [[ "$line" == *"RulesResolved=False/RefNotPermitted"* && "$line" == *"shared"* ]]; then
    denied=true
    break
  fi
  sleep 5
done
[[ "$denied" == "true" ]] || die "cross-namespace RuleSet was not RefNotPermitted"
kubectl patch ruleset shared -n waf-shared --type=merge -p '{"spec":{"allowedNamespaces":{"from":"Selector","selector":{"matchExpressions":[{"key":"kubernetes.io/metadata.name","operator":"In","values":["default"]}]}}}}'
cross_ready=false
for _ in $(seq 1 48); do
  line="$(kubectl get wafpolicy cross -n default -o jsonpath='{range .status.conditions[*]}{.type}={.status}/{.reason} {.message}{" | "}{end}' 2>/dev/null || true)"
  log "cross selector $line"
  if [[ " $line" == *" Ready=True/"* ]]; then
    cross_ready=true
    break
  fi
  sleep 5
done
[[ "$cross_ready" == "true" ]] || die "Selector did not make wafpolicy cross Ready"
CROSS_CLEAN=""
CROSS_HIT=""
for _ in $(seq 1 30); do
  CROSS_CLEAN="$(probe)"
  CROSS_HIT="$(probe -H 'User-Agent: kwshared/1.0')"
  log "probe cross clean=$CROSS_CLEAN shared=$CROSS_HIT"
  [[ "$CROSS_CLEAN" == "200" && "$CROSS_HIT" == "403" ]] && break
  sleep 5
done
[[ "$CROSS_CLEAN" == "200" && "$CROSS_HIT" == "403" ]] || die "want cross clean 200 and kwshared 403, got $CROSS_CLEAN $CROSS_HIT"
kubectl delete wafpolicy cross -n default --wait=true

log "CrowdSec hub collections"
helm upgrade --install kubewaf-crowdsec "$ROOT/charts/kubewaf-crowdsec" \
  --namespace default --wait --timeout 10m
(cd "$ROOT" && go run ./test/e2e/v1alpha1/crowdsecgen -out "$ROOT/bin/crowdsec")
if ! kubectl wait --for=condition=Ready crowdseccollection --all -n default --timeout=300s; then
  kubectl get crowdseccollection -n default --no-headers || true
  die "a CrowdSecCollection was not Ready"
fi
cs_fail=""
cs_policy=""
cs_clean=""
while IFS=$'\t' read -r cs_next cs_file cs_method cs_path cs_hdrs cs_body cs_clear; do
  [[ -z "$cs_file" ]] && continue
  if [[ "$cs_next" != "$cs_policy" ]]; then
    if [[ -n "$cs_policy" ]]; then
      cs_clean="$(probe -H 'User-Agent: kubewaf')"
      log "crowdsec $cs_policy clean=$cs_clean"
      [[ "$cs_clean" == "200" ]] || die "crowdsec clean request want 200, got $cs_clean"
      kubectl delete wafpolicy,ruleset "$cs_policy" -n default --wait=true
    fi
    cs_policy="$cs_next"
    kubectl apply -f "$ROOT/bin/crowdsec/policies/${cs_policy}.yaml"
    cs_ready=false
    for _ in $(seq 1 48); do
      line="$(kubectl get wafpolicy "$cs_policy" -n default -o jsonpath='{range .status.conditions[*]}{.type}={.status}/{.reason} {.message}{" | "}{end}' 2>/dev/null || true)"
      log "crowdsec $cs_policy $line"
      if [[ "$line" == *"RulesResolved=True/"* && " $line" == *" Ready=True/"* ]]; then
        cs_ready=true
        break
      fi
      sleep 5
    done
    [[ "$cs_ready" == "true" ]] || die "$cs_policy RulesResolved or Ready was not True"
  fi
  args=(-g -sS -o /dev/null -w '%{http_code}' --max-time 20 -H 'Host: www.example.com' -X "$cs_method")
  if [[ "$cs_clear" == "true" ]]; then
    args+=(-H 'User-Agent:')
  fi
  if [[ -n "$cs_hdrs" ]]; then
    hdr_text="$(printf '%s' "$cs_hdrs" | base64 -d)"
    while IFS= read -r hdr_line; do
      [[ -n "$hdr_line" ]] && args+=(-H "$hdr_line")
    done <<< "$hdr_text"
  fi
  if [[ -n "$cs_body" ]]; then
    printf '%s' "$cs_body" | base64 -d > "$ROOT/bin/crowdsec-body"
    args+=(--data-binary @"$ROOT/bin/crowdsec-body")
  fi
  cs_code=""
  for _ in $(seq 1 8); do
    cs_code="$(curl "${args[@]}" "http://${NODE_IP}:${NODEPORT}${cs_path}" || true)"
    [[ "$cs_code" == "403" ]] && break
    sleep 2
  done
  log "crowdsec $cs_file $cs_code"
  if [[ "$cs_code" != "403" ]]; then
    cs_fail="$cs_file=$cs_code"
    break
  fi
done < "$ROOT/bin/crowdsec/probes.tsv"
[[ -z "$cs_fail" ]] || die "crowdsec probe $cs_fail"
if [[ -n "$cs_policy" ]]; then
  cs_clean="$(probe -H 'User-Agent: kubewaf')"
  log "crowdsec $cs_policy clean=$cs_clean"
  [[ "$cs_clean" == "200" ]] || die "crowdsec clean request want 200, got $cs_clean"
  kubectl delete wafpolicy,ruleset "$cs_policy" -n default --wait=true
fi
CS_CLEAN="${cs_clean:-000}"

if [[ "${E2E_CRS:-false}" == "true" ]]; then
  log "nightly CRS includes"
  kubectl apply -f "$ROOT/test/e2e/v1alpha1/crs-includes.yaml"
  kubectl wait --for=condition=Ready include/crs-setup include/owasp wafpolicy/crs -n default --timeout=180s
  CRS=""
  for _ in $(seq 1 30); do
    CRS="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 -H 'Host: www.example.com' \
      --get --data-urlencode "id=1' OR '1'='1" "http://${NODE_IP}:${NODEPORT}/" || echo 000)"
    log "probe crs=$CRS"
    [[ "$CRS" == "403" ]] && break
    sleep 5
  done
  [[ "$CRS" == "403" ]] || die "want CRS 403, got $CRS"
fi

log "PASS clean=$CLEAN sqlmap=$SQLMAP marker=$MARKER after_edit marker=$EDITED_MARKER other=$EDITED_OTHER after_delete=$AFTER_DELETE wafpolicy clean=$PROT_CLEAN sqlmap=$PROT_ATTACK after_delete=$PROT_AFTER cross clean=$CROSS_CLEAN shared=$CROSS_HIT"
