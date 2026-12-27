# Changelog

## [0.12.0](https://github.com/btraven00/denet/compare/v0.11.3...v0.12.0) (2026-12-27)


### Features

* **cli:** add denet report, which runs the Python report ([#106](https://github.com/btraven00/denet/issues/106)) ([186e3f5](https://github.com/btraven00/denet/commit/186e3f57422ad2f301bfc23f8d3ce7419bfd9324))
* **cli:** export off-CPU stacks for flamegraph tools (denet stacks) ([#101](https://github.com/btraven00/denet/issues/101)) ([2ff76a1](https://github.com/btraven00/denet/commit/2ff76a1f394014238cc34fb19b95574d1ddc31e0))
* report foreign CPU time on the job's CPU set and energy per socket ([#111](https://github.com/btraven00/denet/issues/111)) ([8ed41b3](https://github.com/btraven00/denet/commit/8ed41b3535900ef14f475aa9119ea0a2e0074da4))


### Bug Fixes

* **cli:** fail early when --enable-ebpf is given to a build without eBPF ([141d304](https://github.com/btraven00/denet/commit/141d30421a5284164eed3d4407fa58c4d8dbf070))
* don't re-read every process on the host to find the job's children ([2a23fd6](https://github.com/btraven00/denet/commit/2a23fd61bd6df5bd721fefd78c7769233746e998))

## [0.11.3](https://github.com/btraven00/denet/compare/v0.11.2...v0.11.3) (2026-11-19)


### Bug Fixes

* **cli:** say when --gpu is ignored because the gpu feature is missing ([5839bdc](https://github.com/btraven00/denet/commit/5839bdcc7a7b120461f64e5e7dedf7ecc49eddf6))
* **ebpf:** count short-lived children from their first syscall ([62f956f](https://github.com/btraven00/denet/commit/62f956f133b76d23ef8931f6c14ee4d69d2da44c))
* **ebpf:** retry sched tracepoint attach on 6.6.0 eventfs ENOENT ([9414a24](https://github.com/btraven00/denet/commit/9414a246702fd2e0f91b59664dba04cf43fda3a0))
* **report:** count each phase's syscalls from cumulative counts ([62129d1](https://github.com/btraven00/denet/commit/62129d12ca70f3e0666af4dbf0764f9026c6ed5c))

## [0.11.2](https://github.com/btraven00/denet/compare/v0.11.1...v0.11.2) (2026-11-16)


### Features

* **cli:** --version lists the features the binary was built with ([ba8162c](https://github.com/btraven00/denet/commit/ba8162c032d5b0d67b422632efd5103161f19d2e))


### Documentation

* **readme:** one section per install method ([dc9a316](https://github.com/btraven00/denet/commit/dc9a31685946f6afe0444fffd2907da93b8b5587))

## [0.11.1](https://github.com/btraven00/denet/compare/v0.11.0...v0.11.1) (2026-11-16)


### Bug Fixes

* **nix:** build the flake with a rustc new enough for ratatui ([407d9cb](https://github.com/btraven00/denet/commit/407d9cb20d8b2343ba3095a4a45752f1489cfcb9))

## [0.11.0](https://github.com/btraven00/denet/compare/v0.10.3...v0.11.0) (2026-11-16)


### Features

* **cli:** add --tui live view of the process tree ([f59b2b2](https://github.com/btraven00/denet/commit/f59b2b291cd5f2939057323f64eca86fba5802e6))
* **cli:** scale the --tui CPU graph to whole cores ([bdb4e4a](https://github.com/btraven00/denet/commit/bdb4e4a4f225f7bb569f436e1fcd15efcbb8b846))
* **cli:** show the end of the log when a --tui command fails ([1fb6b90](https://github.com/btraven00/denet/commit/1fb6b90da3bdc30888bdeeac0ea924abe9c78b26))
* **ebpf:** report off-CPU waits with the kernel stack they waited in ([883634a](https://github.com/btraven00/denet/commit/883634a2f51b48ac41424a3cfa6c637a8a9ca951))
* **gpu:** Apple Silicon GPU frequency ([c0df55d](https://github.com/btraven00/denet/commit/c0df55d07949012bc12118a2ff0aa20edc006755))
* **gpu:** Apple Silicon GPU temperature and total GPU time ([31fa959](https://github.com/btraven00/denet/commit/31fa9593f6a9d49606b5f61967195d7e572e3292))
* **gpu:** Apple Silicon temperature falls back to the SoC die sensors ([00a3ae6](https://github.com/btraven00/denet/commit/00a3ae68a9b610574f745f0424b8c067fd63c801))
* **gpu:** experimental Apple Silicon GPU monitoring ([33175b9](https://github.com/btraven00/denet/commit/33175b99f08ee2c73ecb6e7d7504aac57bd14841))
* **gpu:** report PCIe TX/RX throughput per device ([ea31e83](https://github.com/btraven00/denet/commit/ea31e83b2269a87aa87d10412e9dd25b79a04a29))
* per-tree TCP bytes without eBPF (tcp_rx_bytes/tcp_tx_bytes) ([b0f38a2](https://github.com/btraven00/denet/commit/b0f38a23533649a264ee9325f544568cfeb51b62))
* **scripts:** stress_gpu.py falls back to Apple MPS ([68538a1](https://github.com/btraven00/denet/commit/68538a1bbda433a0a9b6d9255cdc6a0672a161f4))


### Bug Fixes

* **cli:** --quiet no longer suppresses --json records ([e0629ac](https://github.com/btraven00/denet/commit/e0629acccafd7086b867922512e7da104ca0f688))
* count all of a spawned tree's TCP bytes; release check step 1b ([55b4544](https://github.com/btraven00/denet/commit/55b4544c4dbbe6f2379be128b132a0874af0629e))
* **ebpf:** keep the kernel stack of an off-CPU wait when its map slot is taken ([7e9df7b](https://github.com/btraven00/denet/commit/7e9df7ba4cd9ae878b1dcda96c35392b846a6c25))
* **ebpf:** load the off-CPU profiler on kernels before 6.4 ([c5507af](https://github.com/btraven00/denet/commit/c5507af7dce5701ce08fb5607c541ee2f8a7b3e4))
* **gpu:** load libnvidia-ml.so.1 when the unversioned symlink is missing ([a50a3ff](https://github.com/btraven00/denet/commit/a50a3ff77a090a7df774a7c422695846964eddff))
* **gpu:** macOS python build links, --gpu help names Apple Silicon ([f8c12c4](https://github.com/btraven00/denet/commit/f8c12c47160d778b2f2eed9b945168d938649e09))
* pass the child's stdout/stderr through instead of discarding them ([970b5ab](https://github.com/btraven00/denet/commit/970b5abb8449fc215d3ac0724207125f0a84f93c))
* **scripts:** stress_gpu.py failed to resolve torch on Python 3.14 ([25382cf](https://github.com/btraven00/denet/commit/25382cf2088da926238cd19824491643d07ea018))
* **stats:** don't report unavailable perf counters as 0% ([c104f61](https://github.com/btraven00/denet/commit/c104f615ae5f477891671cf5c06544c1b6274386))
* **symbolication:** stop reading /proc/&lt;pid&gt;/maps after a read error ([8841357](https://github.com/btraven00/denet/commit/8841357acea7206399c013d275b9b5d27edffebe))

## [0.10.3](https://github.com/btraven00/denet/compare/v0.10.2...v0.10.3) (2026-09-29)


### Bug Fixes

* **ebpf:** count syscalls of the whole tree, including exited children ([31268d1](https://github.com/btraven00/denet/commit/31268d12cb9cb46e4d2022e636a643833525f1a3))
* **ebpf:** keep off-CPU events of children spawned after start ([181d427](https://github.com/btraven00/denet/commit/181d42739cf10228049cd89598ebe45720682514))
* **ebpf:** report PIDs in denet's own PID namespace ([f65ea1a](https://github.com/btraven00/denet/commit/f65ea1aaf580758be32c84e5fda65453b9f5c4c8))

## [0.10.2](https://github.com/btraven00/denet/compare/v0.10.1...v0.10.2) (2026-09-28)


### Bug Fixes

* **monitor:** capture the final interval before exit ([281ed0d](https://github.com/btraven00/denet/commit/281ed0d56cba6a0cb79385d03a9600c8ea30fb77))

## [0.10.1](https://github.com/btraven00/denet/compare/v0.10.0...v0.10.1) (2026-09-28)


### Bug Fixes

* **rapl:** attribute CPU energy over the whole process tree ([61f316f](https://github.com/btraven00/denet/commit/61f316fccdcb614793f0a671669308a9c5b3576e))

## [0.10.0](https://github.com/btraven00/denet/compare/v0.9.1...v0.10.0) (2026-09-26)


### Features

* record each child's full command line as a `child` record ([95de926](https://github.com/btraven00/denet/commit/95de926550e55bd7a9e81abba1ba1dac25cf1745))


### Bug Fixes

* **cli:** propagate the monitored command's exit code ([b1c6a51](https://github.com/btraven00/denet/commit/b1c6a515644fbcc5166b4f346cb4a695479b5d49))
* **env:** per-CPU cpufreq fields for the job's CPUs, no truncation at offline CPUs, add max frequency ([7b3e1a4](https://github.com/btraven00/denet/commit/7b3e1a4209a932711b53fcb69674a383a23ca32c))


### Performance Improvements

* skip CPU frequency reads when creating a monitor; release the GIL in from_pid ([d4f8fa5](https://github.com/btraven00/denet/commit/d4f8fa58a4871741811ce06f508a7772a94f441e))

## [0.9.1](https://github.com/btraven00/denet/compare/v0.9.0...v0.9.1) (2026-09-25)


### Bug Fixes

* **conda:** build the linux package against glibc 2.28 ([06f66af](https://github.com/btraven00/denet/commit/06f66afc7b83b0e6dc9dadd1123c72f8ffd36e48))
* **python:** release the GIL in run() and stop on zombie processes ([e7c83d9](https://github.com/btraven00/denet/commit/e7c83d90028ce55fc39bb5de51786c1a87727b02))

## [0.9.0](https://github.com/btraven00/denet/compare/v0.8.0...v0.9.0) (2026-09-25)


### Features

* **report:** optional panels; hide empty ones; phases only from shown per-process signals ([0d09a5d](https://github.com/btraven00/denet/commit/0d09a5d9c7150321c342cf1ac58180b774b817f1))


### Bug Fixes

* **ebpf:** hold the command until probes attach so startup activity is counted ([c798ae7](https://github.com/btraven00/denet/commit/c798ae70974da6b701fb2349a4d11e02992c7fc9))
* **gpu:** make GPU monitoring opt-in (--gpu) and drop nvidia-smi ([4df8be7](https://github.com/btraven00/denet/commit/4df8be71e6cd533ee7bea01e6837cd2b77889145))
* **stats:** summarise GPU samples from JSONL without live NVML ([68c61a3](https://github.com/btraven00/denet/commit/68c61a3799ca132d3c9416632c51186c8869d67d))

## [0.8.0](https://github.com/btraven00/denet/compare/v0.7.2...v0.8.0) (2026-07-16)


### Features

* **ebpf:** expose per-child network byte breakdown ([c715632](https://github.com/btraven00/denet/commit/c71563264b8e1752a3e39a2f29755a523dc2fc07))
* **ebpf:** per-process network byte accounting ([#35](https://github.com/btraven00/denet/issues/35)) ([16f4a6b](https://github.com/btraven00/denet/commit/16f4a6b09fa9a157f891ce60dc0df40679be96e1))
* **energy:** CPU (RAPL) + GPU (NVML) energy with per-process attribution ([3b77960](https://github.com/btraven00/denet/commit/3b77960a891e71b4aad83ce3aafb34de3d6acd6f))
* **python:** enable_ebpf flag on the monitoring API ([850370d](https://github.com/btraven00/denet/commit/850370d5c93ebc4bda3566657cf510d125af23ab))
* **report:** per-PID network breakdown widget + example ([6fa5903](https://github.com/btraven00/denet/commit/6fa59036bf89e4bae17e18b41473dc81fa8959ef))
* **report:** static HTML/PNG/SVG report with regime detection, PSI, and eBPF syscall breakdown ([4df4376](https://github.com/btraven00/denet/commit/4df4376a463e4eb3331569889bb292fe3d6b7240))

## [0.7.0](https://github.com/btraven00/denet/compare/v0.6.2...v0.7.0) (2026-05-26)


### Features

* **env:** add env record with host/NUMA/affinity for reproducibility ([#31](https://github.com/btraven00/denet/issues/31)) ([bd497c0](https://github.com/btraven00/denet/commit/bd497c0c4b52c7e352469622c998761fb6aa8c28))
* mem characterization ([#27](https://github.com/btraven00/denet/issues/27)) ([5add293](https://github.com/btraven00/denet/commit/5add2934f1818d7a6c7209ba621563951c79692e))


### Bug Fixes

* **ebpf:** expand syscall probe coverage and fix categorizer mis-bucketing ([#30](https://github.com/btraven00/denet/issues/30)) ([231c8c6](https://github.com/btraven00/denet/commit/231c8c62145c02953392985888be220898766ed7))
* increase waiting time ([f28474f](https://github.com/btraven00/denet/commit/f28474fdcae80aed8a79c6c2c9f25218aaae4a10))

## [0.6.2](https://github.com/btraven00/denet/compare/v0.6.1...v0.6.2) (2026-04-27)


### Bug Fixes

* add conda installation instructions from prefix.dev channel ([d388185](https://github.com/btraven00/denet/commit/d388185a550e928593cc2ba1db1b457fb2195a9b))

## [0.6.1](https://github.com/btraven00/denet/compare/v0.6.0...v0.6.1) (2026-04-23)


### Bug Fixes

* gpu memory utilization pct ([#25](https://github.com/btraven00/denet/issues/25)) ([eaf41cb](https://github.com/btraven00/denet/commit/eaf41cb4cb4c80d5c798077998dec22893062071))

## [0.6.0](https://github.com/btraven00/denet/compare/v0.5.0...v0.6.0) (2026-04-22)


### Features

* expose syscall I/O and page-fault counters for cache/mmap visibility ([#23](https://github.com/btraven00/denet/issues/23)) ([070e0b9](https://github.com/btraven00/denet/commit/070e0b908dc90b40d702055db241105f657a6ca1))
* **summary:** add SyscallIntensitySummary to Summary ([36b2316](https://github.com/btraven00/denet/commit/36b2316d4107fc5081618fcd727d92d18a5627f3))


### Bug Fixes

* add serde aliases for renamed net_rx/tx_bytes fields and update test assertions ([2c62fe1](https://github.com/btraven00/denet/commit/2c62fe11b9fff0c7d231b2a26fc65463d3bc5726))
* **cli:** remove default out.json dump, require explicit --out PATH ([d820cb3](https://github.com/btraven00/denet/commit/d820cb37c4b83831ffec49528e3f69894d7b3eae))
* eBPF tracepoint and document capabilities ([#21](https://github.com/btraven00/denet/issues/21)) ([4ac2872](https://github.com/btraven00/denet/commit/4ac2872a931c4fdc6399d0933864cf7244aaed21))
* **ebpf:** remove duplicate refresh_maps_for_pid calls in OffCpuProfiler constructor ([2722ea7](https://github.com/btraven00/denet/commit/2722ea764e8e135a0690cde302e32bb5c859d444))
* thread aggregation double count ([#24](https://github.com/btraven00/denet/issues/24)) ([c6cfe42](https://github.com/btraven00/denet/commit/c6cfe420da66ab02080c6ef9c0d1570fc72a8d5e))

## [0.5.0](https://github.com/btraven00/denet/compare/v0.4.2...v0.5.0) (2026-04-14)


### Features

* **ebpf:** add off-CPU profiler module (no integration yet) ([2b5a46e](https://github.com/btraven00/denet/commit/2b5a46e9da014c897d99f3e791db72fc3a3d3a48))
* **ebpf:** wire off-CPU profiler into ProcessMonitor ([ccf670d](https://github.com/btraven00/denet/commit/ccf670d8823961e7de1f375133a740547582d0c1))
* **gpu:** add NVIDIA GPU monitoring support ([bd1a942](https://github.com/btraven00/denet/commit/bd1a9423947ea4ebc92df2838a9165225fcf2d96))


### Bug Fixes

* **build:** remove spurious cargo:warning= from informational build messages ([66803d9](https://github.com/btraven00/denet/commit/66803d9b4965c07a63703b1c94ebb60fb1621f8a))
* **cli:** add gpu report to summary and progress ([#16](https://github.com/btraven00/denet/issues/16)) ([e335c2e](https://github.com/btraven00/denet/commit/e335c2efde50555dc16695f54c17d82818e3e41a))
* **cli:** suppress UI output in --json mode; fix summary table alignment ([9d28cef](https://github.com/btraven00/denet/commit/9d28cef5e0dfa6c02444fde9e427f907907a9f3e))
* **ebpf:** correct PID attribution in off-CPU events ([b45553f](https://github.com/btraven00/denet/commit/b45553ff125a145b9208831c2e78ef2a0ec19647))
* **ebpf:** return empty syscall metrics instead of error for zero-syscall workloads ([08372c7](https://github.com/btraven00/denet/commit/08372c7e5fee027cd3cff0865e7e0f142af7f922))

## [0.4.2](https://github.com/btraven00/denet/compare/v0.4.1...v0.4.2) (2025-07-07)


### Bug Fixes

* **build:** allow to build in osx ([b38d333](https://github.com/btraven00/denet/commit/b38d33327864c2345c9999eaf34bf3f2e10c823e))

## [0.4.1](https://github.com/btraven00/denet/compare/v0.4.0...v0.4.1) (2025-06-23)


### Miscellaneous Chores

* update version to 0.4.1 ([b3591b5](https://github.com/btraven00/denet/commit/b3591b54c36f41a91867d4abb67d4db4308ac2fd))

## [0.4.0](https://github.com/btraven00/denet/compare/v0.3.3...v0.4.0) (2025-06-23)


### Features

* allow to write metadata line from monitoring function ([ea81d00](https://github.com/btraven00/denet/commit/ea81d00b7a9d09e44f8b2f95af6bd114e2493d15))
* **docs:** comment on subprocess.run compat ([d60fb1f](https://github.com/btraven00/denet/commit/d60fb1f881aa303cfd69e2f6e3f67d6e0ba6ab19))


### Bug Fixes

* **docs:** remove outdated comment ([79d08b3](https://github.com/btraven00/denet/commit/79d08b3169eb01a44247de4b4a99b3e900c31a92))

## [0.3.3](https://github.com/btraven00/denet/compare/v0.3.2...v0.3.3) (2025-06-21)


### Bug Fixes

* **docs:** format ([df9415b](https://github.com/btraven00/denet/commit/df9415b7feea8aa75c52f5088c81069697de6b06))
* **tests:** exclude python module ([bfe62d5](https://github.com/btraven00/denet/commit/bfe62d5dc9641ab261d266dadf1c142c2e86eb79))
* **tests:** refactor python test suite ([2aeb5ed](https://github.com/btraven00/denet/commit/2aeb5eda6bf4d1e4fa9fbea01130cbf5281445c3))

## [0.3.2](https://github.com/btraven00/denet/compare/v0.3.1...v0.3.2) (2025-06-19)


### Bug Fixes

* **python:** expose child process monitoring ([7033251](https://github.com/btraven00/denet/commit/70332513a5cf20208601f6a418946f8873387548))

## [0.3.1](https://github.com/btraven00/denet/compare/v0.3.0...v0.3.1) (2025-06-19)


### Bug Fixes

* **docs:** bump the version internally ([2ed414e](https://github.com/btraven00/denet/commit/2ed414e87e3fec3ee1d1d09fca8310653a629986))

## [0.3.0](https://github.com/btraven00/denet/compare/v0.2.1...v0.3.0) (2025-06-19)


### Features

* add eBPF profiling integration for syscall tracking ([42a428d](https://github.com/btraven00/denet/commit/42a428d0e2d67c7bbf8a8440f90aeefe5f96b8da))
* implement execute_with_monitoring with signal-based process control ([a2410b4](https://github.com/btraven00/denet/commit/a2410b4f33c6de10a5526990e075e15554de3237))


### Bug Fixes

* **perf:** optimize ProcessMonitor initialization by avoiding expensive system-wide scans ([1bed5ad](https://github.com/btraven00/denet/commit/1bed5ad33af702d59403d0f1f5907738df40874c))
* **tests:** fix tests and build issues, convert to pytest ([f76db7f](https://github.com/btraven00/denet/commit/f76db7fe3fa8426b099bbe607582da870cb40264))
* update adaptive sampling test expectations to account for sampling overhead ([b01ce33](https://github.com/btraven00/denet/commit/b01ce3356332546d42f53ac4f3838dd0d2a92b6c))

## 0.2.1 (2025-06-13)

### Code Refactoring

* migrate to modular architecture ([87fb729](https://github.com/btraven00/denet/commit/87fb7292126da6bbad99734a8eedf99882297bdc))

## 0.2.0 (2025-06-12)


### Features

* add cli utility ([8f4525a](https://github.com/btraven00/denet/commit/8f4525accd7e0917c75d714e62c3b0f645c6e611))
* add execution summary ([cf605da](https://github.com/btraven00/denet/commit/cf605da17d865951583cad0998c55269df512ae9))
* attach to PID ([edf962a](https://github.com/btraven00/denet/commit/edf962aca1375ee695f480405913d90ebfe43972))
* child process monitoring ([fd6f444](https://github.com/btraven00/denet/commit/fd6f444a7e6884b5c199565bd6fb6bbce374e9f3))
* improve CPU measurement accuracy with direct procfs integration ([acac9c1](https://github.com/btraven00/denet/commit/acac9c1c6bce1606400643fa20a4e9e1d3d1805f))
* improve python API ([4ba1006](https://github.com/btraven00/denet/commit/4ba10063e28f0909c99f049e3e35bca1b6c25a8b))
* improve terminal output ([35eb029](https://github.com/btraven00/denet/commit/35eb0291c3eed658ba8213963dc4c9bd93348384))
* metadata separation ([6d0533d](https://github.com/btraven00/denet/commit/6d0533d33c8c0d517baf8f152b0c0b182a8b65aa))
* separate i/o from start of process ([27e24bc](https://github.com/btraven00/denet/commit/27e24bce7cf6c285f480770272f617b31b8db477))
* split network and disk i/o ([f8f3d53](https://github.com/btraven00/denet/commit/f8f3d53c2b8b568363e83164ab57dc4fbcc0ca03))


### Bug Fixes

* account for delta io in children tree ([b9ec550](https://github.com/btraven00/denet/commit/b9ec5507819adbc0168216651bae99d91bfa4a71))
