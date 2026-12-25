#!/usr/bin/env bash
# A long fuzzing campaign (fuzz/run.sh) on a throwaway Azure Spot VM, on the
# committed tree (git HEAD): started in the background through run-command
# (no SSH), looked at and fetched while it runs, the VM deleted after.
#
#   fuzz/vm.sh start <vm> <size> <seconds per target> [target...]
#   fuzz/vm.sh run <vm> <seconds per target> [target...]   # again, on HEAD
#   fuzz/vm.sh status <vm>
#   fuzz/vm.sh fetch <vm>      # artifacts, logs (FETCH_CORPUS=1: corpus) to ~/wafi-work/fuzz-vm/<vm>/
#   fuzz/vm.sh delete <vm>
#
# e.g. JOBS=8 AT_ONCE=6 fuzz/vm.sh start fuzz1 Standard_D48s_v5 3600
# (JOBS × AT_ONCE should be the VM's cores). The VM goes in $RG (default
# wafi-cpubench-jpe) on its bench-vnet/vms subnet and bench-nsg, with a
# public IP for outbound access only. Files travel through
# $WAFI_BENCH_STORAGE (Entra-only; user-delegation SAS).
set -euo pipefail
RG=${RG:-wafi-cpubench-jpe}
STORAGE=${WAFI_BENCH_STORAGE:?set WAFI_BENCH_STORAGE to a storage account}
REPO=$(cd "$(dirname "$0")/.." && pwd)
WORK=${WAFI_WORK:-$HOME/wafi-work}
CMD=${1:-} VM=${2:-}
[ -n "$VM" ] || { sed -n '2,16p' "$0" >&2; exit 2; }

sas() { # container, blob, permissions
  az storage blob generate-sas --auth-mode login --as-user --account-name "$STORAGE" -c "$1" -n "$2" \
    --permissions "$3" --expiry "$(date -u -d '+2 hours' +%Y-%m-%dT%H:%MZ)" --https-only --full-uri -o tsv
}

on_vm() { # script file
  az vm run-command invoke -g "$RG" -n "$VM" --command-id RunShellScript --scripts @"$1" \
    --query 'value[0].message' -o tsv
}

TMP=$(mktemp -d -p "$WORK")
trap 'rm -rf "$TMP"' EXIT
STAMP=$(date +%Y%m%d-%H%M%S)

case $CMD in
start | run)
  if [ "$CMD" = start ]; then
    SIZE=${3:?size}
    shift 3
    az network public-ip create -g "$RG" -n "$VM-ip" --sku Standard -o none
    az vm create -g "$RG" -n "$VM" --image Canonical:ubuntu-24_04-lts:server:latest --size "$SIZE" \
      --vnet-name bench-vnet --subnet vms --public-ip-address "$VM-ip" --nsg bench-nsg \
      --priority Spot --eviction-policy Delete --max-price -1 --os-disk-size-gb 128 \
      --admin-username azureuser --generate-ssh-keys --os-disk-delete-option Delete \
      --nic-delete-option Delete -o none
  else
    shift 2
  fi
  SECONDS_EACH=${1:?seconds per target}
  shift
  # The committed tree, with fuzz/'s scripts as they are here. (Again:
  # the corpus stays, the artifacts and logs of the run before go.)
  git -C "$REPO" archive --format=tar HEAD >"$TMP/fleet.tar"
  tar -rf "$TMP/fleet.tar" -C "$REPO" fuzz/run.sh fuzz/.gitignore
  gzip "$TMP/fleet.tar"
  az storage blob upload --auth-mode login --account-name "$STORAGE" -c bench \
    -n "fuzz/$VM-$STAMP.tgz" -f "$TMP/fleet.tar.gz" -o none --overwrite
  URL=$(sas bench "fuzz/$VM-$STAMP.tgz" r)
  cat >"$TMP/start.sh" <<EOF
#!/bin/bash
set -uo pipefail
export HOME=/root DEBIAN_FRONTEND=noninteractive
cd /root
pgrep -f fuzz/run.sh >/dev/null && { echo "a campaign is running"; exit 1; }
command -v cc >/dev/null || { apt-get update -q >/dev/null 2>&1; apt-get install -y -q build-essential curl >/dev/null 2>&1; }
[ -x /root/.cargo/bin/cargo ] || curl -sSf https://sh.rustup.rs | sh -s -- -y -q --profile minimal --default-toolchain stable >/dev/null 2>&1
source /root/.cargo/env
rustup toolchain install nightly --profile minimal >/dev/null 2>&1
[ -x /root/.cargo/bin/cargo-fuzz ] || cargo install cargo-fuzz --locked >/dev/null 2>&1
mkdir -p /root/Fleet/fuzz && cd /root/Fleet
find . -mindepth 1 -maxdepth 1 ! -name fuzz -exec rm -rf {} +
# (The build too: archive times can make cargo take stale objects.)
find fuzz -mindepth 1 -maxdepth 1 ! -name corpus -exec rm -rf {} +
curl -sf '$URL' | tar -xz -C /root/Fleet
nohup setsid bash -c 'source /root/.cargo/env; JOBS=${JOBS:-8} AT_ONCE=${AT_ONCE:-1} fuzz/run.sh $SECONDS_EACH $*; echo "exit \$?"' \
  >/root/campaign.log 2>&1 </dev/null &
sleep 5; tail -3 /root/campaign.log; cargo +nightly fuzz --version
EOF
  on_vm "$TMP/start.sh"
  ;;
status)
  cat >"$TMP/status.sh" <<'EOF'
#!/bin/bash
cd /root/Fleet/fuzz && grep -E '^(==|failed|all |exit)' /root/campaign.log | tail -20
uptime; find artifacts -type f | head -20; du -sh corpus 2>/dev/null
EOF
  on_vm "$TMP/status.sh"
  ;;
fetch)
  URL=$(sas results "fuzz/$VM-$STAMP.tgz" cw)
  cat >"$TMP/fetch.sh" <<EOF
#!/bin/bash
cd /root/Fleet/fuzz && cp /root/campaign.log logs/ 2>/dev/null
tar -czf /root/out.tgz artifacts logs ${FETCH_CORPUS:+corpus}
curl -sf -X PUT -H 'x-ms-blob-type: BlockBlob' --data-binary @/root/out.tgz '$URL' && echo uploaded
EOF
  on_vm "$TMP/fetch.sh"
  OUT=$WORK/fuzz-vm/$VM/$STAMP
  mkdir -p "$OUT"
  az storage blob download --auth-mode login --account-name "$STORAGE" -c results \
    -n "fuzz/$VM-$STAMP.tgz" -f "$OUT.tgz" -o none
  tar -xzf "$OUT.tgz" -C "$OUT" && rm "$OUT.tgz"
  echo "fetched: $OUT"
  ;;
delete)
  az vm delete -g "$RG" -n "$VM" --yes -o none
  az network public-ip delete -g "$RG" -n "$VM-ip" -o none 2>/dev/null || true
  ;;
*)
  sed -n '2,16p' "$0" >&2
  exit 2
  ;;
esac
