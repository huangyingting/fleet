# XDP guard on Azure with Accelerated Networking

Measured 2026-12-24, japaneast. Raw data: `xdp.json`. Runner:
`scripts/bench/xdp.py`, setup `scripts/bench/xgw.sh` and `attack.sh`.

## Setup

* **Gateway:** bench-xgw, Standard_D4s_v5 (4 vCPU), Spot, Accelerated
  Networking. Ubuntu 24.04, kernel 7.0.0-1027-azure.
  * `eth0` is hv_netvsc; its VF `enP33893s1` is mlx5_core.
  * fleet-gateway release (static musl) proxies plain HTTP to nginx on
    bench-backend (`/1k`).
  * The `[xdp]` guard runs with `mode = "auto"` (attached native),
    `syn_cookies = true`, `drop_closed_ports = true` and
    `syn_per_second = 0`.
* **Attacker:** bench-attack, Standard_D8s_v5, Accelerated Networking.
  * Floods come from 10.80.1.51 with trafgen (4 cores), to the next-hop MAC
    12:34:56:78:9a:bc. Outgoing RSTs from .51 are dropped.
  * Legitimate load comes from 10.80.1.50 at the same time:
    * wrk, 4 threads and 64 keep-alive connections, for 30 s;
    * then 20 fresh curl connections.
* **Each scenario** runs with the guard on, and again off (the process
  stopped, the filter detached) under the same flood.
* **Gateway metrics** come from a per-second sampler: CPU, the guard's
  counters, the VF's own XDP counters, and the kernel's SYN cookies.

## Results

| Scenario | XDP | Attack sent (pps) | Reached the gateway (pps) | Handled by XDP (pps) | Gateway CPU / softirq | Legit keep-alive req/s | p99 | Errors | 20 new connections |
|---|---|---|---|---|---|---|---|---|---|
| No flood | on | - | - | - | 97.7% / 16.1% | 35,153 | 2.9 ms | 0 | 20/20, 1 ms |
| No flood | off | - | - | - | 96.4% / 15.6% | 38,335 | 2.6 ms | 0 | 20/20, 1 ms |
| Banned source, UDP, one flow | **on** | 2,197,875 | 2,265,290 | **2,165,578 dropped in the VF driver** | 97.1% / 22.4% | **34,358** | **2.9 ms** | **0** | 20/20, 1 ms |
| Banned source, UDP, one flow | off | 2,163,581 | 613,578 (the rest lost at the NIC) | - | 95.2% / 36.7% | 29,036 | **806.9 ms** | **40** | 20/20, 54 ms |
| SYN flood, new flows | **on** | 1,563,221 | 12,027 | **8,366 SYN cookies/s from the VF driver** | 9.7% / 1.8% | see note 3 | | | **20/20, 1 ms** |
| SYN flood, new flows | off | 1,949,330 | 11,737 | - (kernel sent 10,644 cookies/s) | 1.7% / 1.0% | see note 3 | | | **15/20, 870 ms** |
| SYNs to a closed port, new flows | **on** | 1,546,027 | 18,065 | **7,643 dropped** | 10.8% / 1.8% | see note 3 | | | **20/20, 1 ms** |
| SYNs to a closed port, new flows | off | 1,989,229 | 10,312 | - | 1.9% / 1.1% | see note 3 | | | 17/20, 854 ms |

* **Banned-source flood.** The guard dropped 2.17 Mpps (64-byte UDP from a
  banned address) inside the mlx5 VF driver.
  * The gateway kept serving the legitimate client with an unchanged p99
    (2.9 ms against 2.9 ms without a flood) and no errors. Throughput was
    2% below the no-flood run, and softirq rose from 16% to 22%.
  * Without the guard, the same flood overran the receive path. Only 28% of
    the packets reached the stack, and legitimate packets were lost with
    them: p99 went to 807 ms, there were 40 errors, and new connections
    took 54 ms.
* **SYN cookies in the driver.** With the guard, the SYN flood was answered
  from the VF driver (XDP_TX) and the kernel sent no cookies of its own.
  Fresh legitimate connections took 1 ms and all succeeded. Without the
  guard, the kernel answered, and 5 in 20 connections failed or took
  around 1 s (SYN retransmits).
* **Closed ports.** SYNs to a port nothing listens on were dropped in the
  driver.

## What shows the accelerated path is used

* `ip link`: `eth0` has `prog/xdp id 55 name xdp_guard`, attached in native
  mode with LRO off. The VF `enP33893s1` (mlx5_core) is enslaved to
  `eth0`.
* Every packet arrives through the VF: `ethtool -S eth0` `vf_rx_packets`
  grows with the traffic. The guard's `passed` counter tracked the VF's
  `rx_packets` (117,365/s against 117,403/s without a flood).
* The VF's own driver counters move with the guard's:
  * mlx5 `rx_xdp_drop` grew 2,165,612/s while the guard counted 2,165,578
    denied/s;
  * mlx5 `rx_xdp_tx_xmit` reached 745,550 for the SYN cookies the guard
    sent.

  netvsc gives the program to the VF driver directly, so `ip link` on the
  VF does not list it; these counters show that it runs there.

## Caveats

1. **Azure's SDN shapes floods before they reach the VM.**
   * A single flow of UDP passes at about 2.2 Mpps.
   * Repeated SYNs on one flow are cut to about 140/s, so the "banned
     source, SYN, one flow" runs measure nothing about XDP and are left out
     of the table (they are in `xdp.json`).
   * New flows (random source ports) arrived at about 10,000–18,000/s,
     whatever the attacker sent (1.5–2 Mpps).
   * The first run of the session saw 12,337 cookies/s. Later runs saw
     less, as Azure's flow table filled with earlier floods.
   * So on Azure, a SYN flood never reaches a single VM at line rate. The
     driver path matters most for high-rate single-flow and UDP floods.
2. **Spoofed sources are not possible.** Azure drops packets whose source
   is not the sending NIC's address, so the floods come from one address.
3. **Keep-alive load in the new-flow scenarios.**
   * The legitimate client and the flood share the attacker VM, and that
     VM's Azure flow setup is saturated by the flood. wrk's 64 connections
     could not be set up in the later runs, with or without the guard
     (shown as "no connection" in `xdp.json`).
   * In the first run of the "SYN flood, new flows" scenario with the
     guard on, before the flow table filled, wrk sustained 38,115 req/s
     with no errors while 1,710 cookies/s were sent.
   * The fresh-connection results (20/20 in 1 ms with the guard, against
     15/20 and 870 ms without) come from the same VM, so they are subject
     to the same limit. They favor the guard consistently across runs.
   * A third VM as the legitimate client would separate the two effects.
4. **Throughput without a flood.** The gateway is CPU-bound on the
   legitimate load alone: about 35,000–38,000 req/s on 4 vCPU through the
   proxy. The difference between the guard on and off without a flood
   (35,153 against 38,335) is within run-to-run variation. An earlier pair
   measured 38,461 on and 37,733 off.

No problems were found in the XDP code: native attach on netvsc with
Accelerated Networking, drops and cookies from the VF driver, counters,
stats file, ban sync and reload all behaved as designed.
