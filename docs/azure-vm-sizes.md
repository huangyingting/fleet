# Choosing Azure VM sizes

WaFi picks CPU-specific code at start-up: AVX-512 or AVX2 on x86, NEON on
Arm, plus special instructions where the CPU has them, such as SHA-NI and
AVX-512 VNNI (AMX and bf16 support is in progress). Which Azure size the
gateway runs on therefore decides which of these paths it gets. This page
maps the Azure VM series to their CPUs and instruction sets, and recommends
sizes for the gateway and the model nodes.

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
4. **Dsv6 or Dsv7 (Emerald or Granite Rapids).** Worth it when the
   classifier dominates (heavy LLM traffic), if AMX makes it markedly
   faster. The comparison is pending.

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

## Pending measurements

When the bf16, int8 and AMX classifier work finishes, the measured speeds
for every family above (1 and 4 threads, short and long texts) will be
added here. Throughput per dollar will follow, from them and current Spot
and pay-as-you-go prices.
