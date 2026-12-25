# Choosing Azure VM sizes

WaFi picks CPU-specific code at start-up: AVX-512 or AVX2 on x86, NEON on
Arm, plus special instructions where the CPU has them, such as SHA-NI,
AVX-512 VNNI and BF16, AMX, and Arm's BF16 and I8MM. Which Azure size the
gateway runs on therefore decides which of these paths it gets. This page
maps the Azure VM series to their CPUs and instruction sets, gives the
classifier's measured speed per CPU family, and recommends sizes for the
gateway and the model nodes.

## Series share CPUs within a generation

Within one generation, the D (general purpose, 4 GB per vCPU), E (memory,
8 GB per vCPU), F (compute), L (local NVMe) and B (burstable) series run on
the same processors. They differ in memory per vCPU, local disk and
whether CPU is burstable. The instruction paths follow the processor, so
a Dasv6, an Easv6 and a Fasv6 run the same code.

## CPU families

Status:

* **probed:** `lscpu` was read on a VM of that size.
* **measured:** WaFi's tests and benchmarks were also run on it.
* **documented:** the CPU comes from Azure's documentation only.

| Processor | Azure series | Instructions WaFi can use | Status |
| --- | --- | --- | --- |
| Intel Xeon 6973P-C (Granite Rapids) | Dsv7, Ddsv7, Dlsv7, Esv7, Edsv7 | AVX-512, VNNI, BF16, FP16, AMX-BF16/INT8, SHA-NI | probed 2026-12-25 |
| Intel Xeon 8573C (Emerald Rapids) | Dsv6, Ddsv6, Dlsv6, Esv6, Edsv6, Ebsv6, FXmsv2 (high frequency) | AVX-512, VNNI, BF16, AMX-BF16/INT8, SHA-NI | measured |
| Intel Xeon 8370C (Ice Lake) | Dv5, Dsv5, Ev5, Esv5, Lsv3, Bsv2 | AVX-512, VNNI, VBMI, SHA-NI | measured |
| Intel Cascade Lake / Skylake / Broadwell | Dv4, Ev4, Fsv2, Dv3, Ev3 and older | AVX-512 (Skylake, Cascade Lake; VNNI on Cascade Lake) or AVX2; no SHA-NI | documented |
| AMD EPYC 9005 (zen5, Turin) | Dasv7, Dalsv7, Easv7, Fasv7, Falsv7, Famsv7, Lasv5 | AVX-512 (full width), VNNI, BF16, SHA-NI | measured |
| AMD EPYC 9004 (zen4, Genoa) | Dasv6, Dalsv6, Easv6, Fasv6, Falsv6, Famsv6, Lasv4, HBv4, HX, DCasv6, ECasv6 | AVX-512 (256-bit units), VNNI, BF16, SHA-NI | measured |
| AMD EPYC 7003 (zen3, Milan) | Dasv5, Easv5, Basv2, Lasv3, HBv3, DCasv5, ECasv5 | AVX2, SHA-NI | measured |
| Azure Cobalt 200 (Neoverse V3) | Dpsv7, Dpdsv7, Dplsv7, Epsv7 | NEON, dot product, BF16, I8MM, SVE2, SHA1/SHA2/SHA3 | probed 2026-12-25 |
| Azure Cobalt 100 (Neoverse N2) | Dpsv6, Dpdsv6, Dplsv6, Epsv6 | NEON, dot product, BF16, I8MM, SVE2 (128-bit), SHA1/SHA2 | measured |
| Ampere Altra (Neoverse N1) | Dpsv5, Dplsv5, Epsv5, Bpsv2 | NEON, dot product, SHA1/SHA2; no BF16 or I8MM | measured |

Notes:

* **Older CPUs.** CPUs without AVX2 (the oldest A, D and G sizes) run the
  portable code. It is correct but slower.
* **SVE2.** On both Cobalt generations SVE2 is the same width as NEON, so
  it brings no gain over NEON.
* **Region availability** (checked 2026-12-25):

  | Size | japaneast | southeastasia | eastus2 |
  | --- | --- | --- | --- |
  | Dsv7 (Granite Rapids) | no | no | yes |
  | Dpsv7 (Cobalt 200) | yes | not checked | not checked |

  Check a region with:

  ```bash
  az vm list-skus -l <region> --resource-type virtualMachines --query "[].family" -o tsv | sort -u
  ```
* **Checking a VM's CPU.** Ports may be closed, so read the CPU through
  run-command:

  ```bash
  az vm run-command invoke -g <rg> -n <vm> --command-id RunShellScript \
    --scripts "lscpu | grep -E 'Model name|Flags'"
  ```

  `WAFI_GUARD_ISA` overrides the classifier's choice, for comparisons.

## Recommendations

### Gateway

The gateway spends its CPU on TLS, the WAF and, on LLM sites, the
prompt-injection classifier. It needs little memory.

1. **Fasv7 or Fasv6 (AMD zen5 or zen4, compute optimised).** Each vCPU is a
   whole core, not a hyperthread, so throughput scales with vCPUs and
   stays steady under load. These CPUs have AVX-512, VNNI and BF16. They
   are the first choice for busy gateways.
2. **Falsv7, Falsv6, Dalsv7, Dalsv6 (low memory).** The same CPUs with
   2 GB per vCPU, cheaper per core. The gateway rarely needs more.
3. **Dpsv6 or Dpsv7 (Cobalt 100 or 200).** Arm is usually the best price per
   core. Both generations have BF16 and I8MM for the classifier.
4. **Dsv6 or Dsv7 (Emerald or Granite Rapids).** Worth considering when
   the classifier dominates (heavy LLM traffic). AMX speeds up the default
   precision on mid and long texts, and the opt-in `bf16` and `int8` most
   of all (see the measurements below). A 4-vCPU Dsv6 has 2 cores, so
   compare per core and per price, not per vCPU.

Avoid:

* **B series in production.** Once CPU credits run out, a burstable VM
  drops to its baseline. B2als_v2 remains the default for tests
  (`infra/gateway/main.bicep`, `deploy/environments/example.json`).
* **M, HB, HX and N series.** They are priced for memory, HPC or GPUs that
  the gateway doesn't use.
* **Confidential sizes (DC, EC), unless you need memory encryption.** They
  have the same instructions as their generation, at some extra cost per
  request.

### Model nodes

Model nodes are meant to run vLLM on Spot GPU sizes (N series). Today the
nodes run `wafi-mock-llm` on small CPU sizes. The following aren't built
yet:

* the NVIDIA driver and vLLM in the node image;
* GPU health and metrics in the node agent;
* placing models by GPU memory in the controller.

The classifier stays on the gateway's CPU. It is small enough that copying
short texts to a GPU and back would cost more than the GPU saves.

## Classifier speed per CPU family

The prompt-injection classifier
([LLM protection](gateway.md#llm-protection)) measured on 4-vCPU Spot VMs
in japaneast, 2026-12-25:
- **Texts:** short (15 tokens), mid (97) and long (512).
- **Threads:** 1 and 4 per classification (`threads`).
- **Method:** each configuration ran as a fresh process in each of three
  interleaved rounds; the figures are medians in milliseconds per text.
- **Kernels:** level, tiles and paths chosen by WaFi's own calibration at
  start-up.

`f16` is the gateway's default precision, `f32` the library's. `bf16` and
`int8` are opt-in, because they change some verdicts (see
[Precision](gateway.md#llm-protection)).

| CPU (size) | Threads | f16 (default): short / mid / long | f32 | bf16 (opt-in) | int8 (opt-in) |
| --- | --- | --- | --- | --- | --- |
| Emerald Rapids 8573C (D4s_v6, 2 cores) | 1 | 23.9 / 84.9 / 460.0 | 44.3 / 123.1 / 642.6 | 8.2 / 36.5 / 277.5 | 10.8 / 53.0 / 354.4 |
| | 4 | 12.1 / 52.1 / 270.2 | 18.1 / 60.5 / 328.0 | 6.4 / 26.5 / 156.1 | 8.4 / 34.6 / 202.4 |
| Zen 4 EPYC 9V74 (D4as_v6) | 1 | 29.7 / 174.9 / 1045.5 | 28.6 / 189.5 / 1072.9 | 14.5 / 91.8 / 632.4 | 16.4 / 99.2 / 717.9 |
| | 4 | 16.1 / 88.5 / 527.3 | 15.9 / 95.3 / 542.1 | 8.5 / 48.7 / 326.5 | 10.6 / 53.1 / 348.7 |
| Zen 5 EPYC 9V45 (D4as_v7) | 1 | 15.0 / 72.9 / 430.2 | 16.8 / 74.3 / 436.9 | 8.6 / 41.9 / 270.5 | 9.0 / 45.5 / 319.0 |
| | 4 | 7.5 / 36.8 / 221.3 | 9.3 / 39.1 / 221.6 | 4.8 / 21.9 / 141.2 | 5.6 / 23.6 / 153.1 |
| Cobalt 100 (D4ps_v6) | 1 | 80.6 / 327.5 / 1854.1 | 78.7 / 372.9 / 2172.6 | 30.1 / 135.6 / 979.9 | 38.5 / 175.7 / 1159.9 |
| | 4 | 22.6 / 89.6 / 490.5 | 22.6 / 100.1 / 577.6 | 9.9 / 39.2 / 262.3 | 12.0 / 49.4 / 311.2 |
| Ampere Altra (D4ps_v5) | 1 | 92.1 / 449.3 / 2722.8 | 100.8 / 458.4 / 2730.4 | as f16 | as f16 |
| | 4 | 26.4 / 124.4 / 732.4 | 29.7 / 126.4 / 740.8 | as f16 | as f16 |

What each CPU uses:
- **Instructions for `bf16` and `int8`:**

  | CPU | `bf16` | `int8` |
  | --- | --- | --- |
  | Emerald Rapids | AMX | AMX |
  | Zen 4 and Zen 5 | AVX-512 BF16 | AVX-512 VNNI |
  | Cobalt 100 | BFMMLA | I8MM |

  Altra has neither, so both run as `f16` there.
- **bf16x3** runs automatically under the default `f16` where it measured
  faster: long texts on Emerald Rapids (AMX) and on Cobalt (BFMMLA). It
  splits each product into three bf16 products and keeps `f16`'s verdicts.
  Zen 4 and Zen 5 have no AMX, so their default path is the plain `f16`
  one.
- **Ice Lake (Dv5, Dsv5):** not in this run. It has AVX-512 VNNI (opt-in
  `int8`) but no BF16.

Start-up, including the calibration that picks these paths (model load,
`f16` weights):

| CPU | Start-up |
| --- | --- |
| Emerald Rapids | 1.57 s |
| Zen 4 | 0.90 s |
| Zen 5 | 0.58 s |
| Cobalt 100 | 1.05 s |
| Altra | 1.05 s |

The extra calibration for these paths made start-up slower on Arm (from
0.42 s on Cobalt and 0.62 s on Altra) and on Emerald Rapids (from 1.42 s).
Reducing it is in progress.

Still to measure: Granite Rapids (Dsv7), Cobalt 200 (Dpsv7), Ice Lake on a
quiet VM, and throughput per dollar from these figures and current Spot and
pay-as-you-go prices.
