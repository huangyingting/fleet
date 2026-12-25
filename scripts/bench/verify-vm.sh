#!/usr/bin/env bash
# Run a benchmark on a quiet Azure Spot VM instead of the (shared) dev
# machine: the working tree and a bench directory from ~/wafi-work travel
# there, the command runs through run-command (no SSH), and the bench
# directory comes back with its results.
#
#   scripts/bench/verify-vm.sh <vm> <size> <bench dir under ~/wafi-work> <command>
#   scripts/bench/verify-vm.sh delete <vm>
#
# e.g. scripts/bench/verify-vm.sh icx Standard_D8s_v5 perf-common/bench ./run-all.sh
#
# On the VM the repository is at ~/Fleet and the bench directory at the same
# place under ~/wafi-work, so relative paths between them hold; the command
# runs in the bench directory. Results land in ~/wafi-work/verify/<vm>/.
# The VM is created on first use (resource group $RG, default
# wafi-cpubench-jpe, with its bench-vnet/vms subnet and bench-nsg; a public
# IP for outbound access, no inbound rules) and kept for further runs.
# Files travel through $WAFI_BENCH_STORAGE (Entra-only; user-delegation
# SAS, two hours).
set -euo pipefail
RG=${RG:-wafi-cpubench-jpe}
STORAGE=${WAFI_BENCH_STORAGE:?set WAFI_BENCH_STORAGE to a storage account}
REPO=$(cd "$(dirname "$0")/../.." && pwd)
WORK=${WAFI_WORK:-$HOME/wafi-work}

if [ "${1:-}" = delete ]; then
  az vm delete -g "$RG" -n "$2" --yes -o none
  az network public-ip delete -g "$RG" -n "$2-ip" -o none 2>/dev/null || true
  exit
fi
[ $# -ge 4 ] || { sed -n '2,20p' "$0" >&2; exit 2; }
VM=$1 SIZE=$2 BENCH=${3%/} CMD=$4
[ -d "$WORK/$BENCH" ] || { echo "no $WORK/$BENCH" >&2; exit 2; }

sas() { # container, blob, permissions
  az storage blob generate-sas --auth-mode login --as-user --account-name "$STORAGE" -c "$1" -n "$2" \
    --permissions "$3" --expiry "$(date -u -d '+2 hours' +%Y-%m-%dT%H:%MZ)" --https-only --full-uri -o tsv
}

if ! az vm show -g "$RG" -n "$VM" -o none 2>/dev/null; then
  IMAGE=Canonical:ubuntu-24_04-lts:server:latest
  [[ $SIZE == *p*_v* ]] && IMAGE=Canonical:ubuntu-24_04-lts:server-arm64:latest
  az network public-ip create -g "$RG" -n "$VM-ip" --sku Standard -o none
  az vm create -g "$RG" -n "$VM" --image $IMAGE --size "$SIZE" --vnet-name bench-vnet --subnet vms \
    --public-ip-address "$VM-ip" --nsg bench-nsg --priority Spot --eviction-policy Delete --max-price -1 \
    --admin-username azureuser --generate-ssh-keys --os-disk-delete-option Delete --nic-delete-option Delete -o none
else
  az vm start -g "$RG" -n "$VM" -o none # a no-op if it is running
fi

# The working tree (tracked and new files, as on disk) and the bench directory.
STAMP=$(date +%Y%m%d-%H%M%S)
TMP=$(mktemp -d -p "$WORK")
trap 'rm -rf "$TMP"' EXIT
(cd "$REPO" && git ls-files -co --exclude-standard -z | tar -czf "$TMP/fleet.tgz" --null -T -)
tar -czf "$TMP/bench.tgz" -C "$WORK" --exclude=target --exclude='results-*' "$BENCH"
for f in fleet bench; do
  az storage blob upload --auth-mode login --account-name "$STORAGE" -c bench -n "verify/$VM-$STAMP-$f.tgz" \
    -f "$TMP/$f.tgz" -o none --overwrite
done
FLEET_URL=$(sas bench "verify/$VM-$STAMP-fleet.tgz" r)
BENCH_URL=$(sas bench "verify/$VM-$STAMP-bench.tgz" r)
OUT_URL=$(sas results "verify/$VM-$STAMP.tgz" cw)

cat >"$TMP/run.sh" <<EOF
#!/bin/bash
set -uo pipefail
export HOME=/root DEBIAN_FRONTEND=noninteractive
cd /root
command -v cc >/dev/null || { apt-get update -q >/dev/null 2>&1; apt-get install -y -q build-essential curl >/dev/null 2>&1; }
[ -x /root/.cargo/bin/cargo ] || curl -sSf https://sh.rustup.rs | sh -s -- -y -q --profile minimal >/dev/null 2>&1
source /root/.cargo/env
rm -rf /root/Fleet "/root/wafi-work/$BENCH"; mkdir -p /root/Fleet /root/wafi-work
curl -sf '$FLEET_URL' | tar -xz -C /root/Fleet
curl -sf '$BENCH_URL' | tar -xz -C /root/wafi-work
cd "/root/wafi-work/$BENCH"
( $CMD ) > verify.log 2>&1
echo "exit \$?" >> verify.log
tar -czf /root/out.tgz -C /root/wafi-work --exclude=target "$BENCH"
curl -sf -X PUT -H 'x-ms-blob-type: BlockBlob' --data-binary @/root/out.tgz '$OUT_URL'
tail -5 verify.log
EOF
az vm run-command invoke -g "$RG" -n "$VM" --command-id RunShellScript --scripts @"$TMP/run.sh" \
  --query 'value[0].message' -o tsv

mkdir -p "$WORK/verify/$VM"
az storage blob download --auth-mode login --account-name "$STORAGE" -c results -n "verify/$VM-$STAMP.tgz" \
  -f "$WORK/verify/$VM/$STAMP.tgz" -o none
mkdir -p "$WORK/verify/$VM/$STAMP" && tar -xzf "$WORK/verify/$VM/$STAMP.tgz" -C "$WORK/verify/$VM/$STAMP"
echo "results: $WORK/verify/$VM/$STAMP/$BENCH"
