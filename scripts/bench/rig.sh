#!/usr/bin/env bash
# The Azure machines for scripts/bench (run.py, xdp.py). All are Spot VMs
# with Accelerated Networking. They have no inbound rules and are reached
# only through run-command; a public IP each gives them outbound access,
# so no NAT gateway is needed.
#   bench-gw       10.80.1.10  $GW_SIZE (Standard_D4s_v5)      the proxy under test
#   bench-client   10.80.1.20  $CLIENT_SIZE (Standard_D8s_v5)  wrk, h2load, trafgen
#   bench-backend  10.80.1.30  $BACKEND_SIZE (Standard_D4s_v5) nginx upstream
#
#   scripts/bench/rig.sh up <tarball>       create them and install everything
#   scripts/bench/rig.sh gateway <tarball>  reinstall the gateway from a new build
#   scripts/bench/rig.sh down               delete the resource group
#
# The tarball comes from scripts/package-gateway.sh. It travels through a
# storage account with Entra-only access ($WAFI_BENCH_STORAGE, container
# "bench"), via a read-only user-delegation SAS that expires in two hours.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RG=rg-wafi-bench LOC=${LOC:-japaneast}
STORAGE=${WAFI_BENCH_STORAGE:?set WAFI_BENCH_STORAGE to a storage account}
IMAGE=Canonical:ubuntu-24_04-lts:server:latest

on() { # vm, script, files...
  local vm=$1 script=$2; shift 2
  python3 -I - "$HERE" "$vm" "$script" "$@" <<'EOF'
import sys
sys.path.insert(0, sys.argv[1])
import run
print(run.stdout(run.run(sys.argv[2], sys.argv[3], tuple(sys.argv[4:]))))
EOF
}

url() { # file: a read-only URL for it
  local blob="wafi-$(date +%s)-$(basename "$1")"
  az storage blob upload --auth-mode login --account-name "$STORAGE" -c bench -n "$blob" -f "$1" -o none --overwrite
  az storage blob generate-sas --auth-mode login --as-user --account-name "$STORAGE" -c bench -n "$blob" \
    --permissions r --expiry "$(date -u -d '+2 hours' +%Y-%m-%dT%H:%MZ)" --https-only --full-uri -o tsv
}

vm() { # name, ip, size
  az network public-ip create -g $RG -n "$1-ip" --sku Standard -o none
  az network nic create -g $RG -n "$1-nic" --vnet-name bench-vnet --subnet bench --private-ip-address "$2" \
    --public-ip-address "$1-ip" --network-security-group bench-nsg --accelerated-networking true -o none
  az vm create -g $RG -n "$1" --image $IMAGE --size "$3" --nics "$1-nic" \
    --priority Spot --eviction-policy Delete --max-price -1 \
    --admin-username azureuser --generate-ssh-keys --os-disk-delete-option Delete -o none
}

case ${1:-} in
  up)
    [ -f "${2:-}" ] || { echo "usage: $0 up <tarball>" >&2; exit 2; }
    az group create -n $RG -l "$LOC" -o none
    az network nsg create -g $RG -n bench-nsg -o none
    az network vnet create -g $RG -n bench-vnet --address-prefixes 10.80.0.0/16 \
      --subnet-name bench --subnet-prefixes 10.80.1.0/24 -o none
    vm bench-gw 10.80.1.10 "${GW_SIZE:-Standard_D4s_v5}" &
    vm bench-client 10.80.1.20 "${CLIENT_SIZE:-Standard_D8s_v5}" &
    vm bench-backend 10.80.1.30 "${BACKEND_SIZE:-Standard_D4s_v5}" &
    wait
    WAFI_URL=$(url "$2")
    on bench-backend "bash /tmp/bench/backend.sh" common.sh backend.sh &
    on bench-client "bash /tmp/bench/client.sh" common.sh client.sh &
    on bench-gw "WAFI_URL='$WAFI_URL' bash /tmp/bench/gateway.sh" common.sh gateway.sh &
    wait
    ;;
  gateway)
    [ -f "${2:-}" ] || { echo "usage: $0 gateway <tarball>" >&2; exit 2; }
    WAFI_URL=$(url "$2")
    on bench-gw "mkdir -p /opt/wafi && curl -fsSL '$WAFI_URL' | tar -xz -C /opt/wafi --strip-components=1 \
      && install -m 0755 /opt/wafi/bin/wafi-gateway /usr/local/bin/wafi-gateway && wafi-gateway --version"
    ;;
  down)
    az group delete -n $RG --yes --no-wait
    ;;
  *)
    sed -n '2,17p' "$0" >&2; exit 2
    ;;
esac
