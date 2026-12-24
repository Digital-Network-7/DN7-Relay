# Local mixed-load observations

**English** · [简体中文](RESULTS.zh-CN.md) · [Method and source revisions](README.md)

Initial measurements taken on 2026-12-23 UTC on a shared Darwin arm64 development machine with release builds, Python 3.9.6, Node.js 24.17.0 and ws 8.23.4. CPU and memory were not limited to the target hardware. All addresses were dynamic loopback addresses. The rate column denotes software pacing. Each run had its own workspace.

## Initial staircase

All times are milliseconds. The 20-probe unloaded baseline p95 was 0.617 ms at the 30 Mbps setting and 1.734 ms at the 200 Mbps setting. Mixed samples require observed file overlap. Each step included one simultaneous upload/download pair. Small groups and negative deltas reflect normal sampling variability.

| Mbps | PTYs | Echoes | Open p95 | Echo p95 | Δ p95 | Mixed p95 | Revoke p99, end to end | Pair duration |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 30 | 1 | 17 | 153.875 | 7.660 | +7.043 | 7.660 | 1.843 | 1055.573 |
| 30 | 8 | 136 | 133.675 | 1.492 | +0.875 | 1.498 | 0.985 | 993.074 |
| 30 | 16 | 272 | 207.118 | 1.188 | +0.571 | 1.148 | 1.050 | 992.422 |
| 30 | 32 | 544 | 113.359 | 2.147 | +1.530 | 1.780 | 1.218 | 988.333 |
| 200 | 1 | 12 | 103.163 | 0.778 | −0.956 | 0.450 | 0.824 | 506.541 |
| 200 | 8 | 104 | 100.539 | 1.045 | −0.689 | 1.007 | 0.864 | 500.479 |
| 200 | 16 | 192 | 99.646 | 1.413 | −0.321 | 1.046 | 0.829 | 507.261 |
| 200 | 32 | 384 | 103.078 | 2.683 | +0.949 | 2.163 | 0.748 | 508.516 |

Both runs completed 158 opens and authorized closes each, including the baseline, all steps and 100 additional serial cycles. All eight file pairs had confirmed overlap, matching content and exact meter totals. No failure was observed. Both measured echo deltas and full control round-trip samples are specific to this host. The local revocation processing interval inside Relay was not instrumented.

| Simulated Mbps | 100-cycle revoke p99, ms | Relay RSS start / sampled max / end, KiB | Descriptor count start / sampled max / end | File bytes per direction | Total seconds |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 30 | 2.917 | 23056 / 36032 / 36032 | 24 / 126 / 24 | 8388676 | 25.793 |
| 200 | 1.512 | 22912 / 35584 / 35584 | 24 / 126 / 24 | 33554500 | 21.841 |

Each step's pair exceeded the initial file burst. At 29 Mbps the 4,194,338-byte pair with a 906,250-byte burst has a theoretical minimum duration of 907.059 ms. The shortest measured duration was 988.333 ms. At 199 Mbps the 16,777,250-byte pair with a 6,218,750-byte burst requires at least 424.462 ms. The shortest duration was 500.479 ms. These whole-request intervals include connection setup and storage. They cannot establish short-interval fairness or line speed.

Memory stayed above the initial idle level. From cycle 25 through 100, combined Relay RSS grew by 32 KiB at each setting. All sampled idle descriptor counts returned to 24. The file process consumed approximately 3.13 and 1.79 CPU seconds across each four-pair test respectively. Further measurement should check pacing granularity before extrapolating to smaller machines.

## Initial thirty-minute hold

The 30 Mbps software profile maintained 32 PTYs for 1800.010 seconds. A fresh baseline measured 0.534 ms echo p95. All 360 scheduled probe rounds ran, with extra probes during file operations and one final round. The 60 simultaneous upload/download pairs ran every 30 seconds. Traffic was periodic, with both file requests outstanding for a median of 601.781 ms per pair. Continuous file saturation remains untested.

| Observation | Count | p50 ms | p95 ms | p99 ms | Maximum ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| Open through prompt | 32 | 115.962 | 129.816 | 130.261 | 130.261 |
| Echo | 32800 | 1.399 | 5.785 | 6.951 | 11.367 |
| Echo within both file intervals | 21216 | 1.279 | 2.073 | 2.869 | 11.367 |
| End-to-end revoke | 32 | 0.900 | 1.857 | 3.991 | 3.991 |
| File pair | 60 | 990.328 | 999.117 | 1024.609 | 1024.609 |

Echo p95 rose 5.251 ms over the unloaded sample. All 120 file operations completed, moving 125,830,140 bytes in each direction. The run including the baseline counted 164,100 terminal input bytes and 1,805,991 output bytes. Every total matched the independent payload counters, with zero pending and unknown bytes at release. No failed operation was observed.

The two Relay processes started at 24 descriptors, peaked at 126, held 120 after each pair and returned to 24. Their sampled RSS started at 22,848 KiB, reached 35,936 KiB after pair 10, and reached 36,144 KiB after pair 60. That last value was both the sampled high and the post-release reading. The 208 KiB rise after pair 10 deserves a longer observation. These samples do not rule out gradual growth.

## Coalescing small refills

A second series compared [the original queue](https://github.com/Digital-Network-7/DN7-Relay/commit/d8fc45ee0fa904950a06a3e8e194aaa195f6d0c5aa88cf4367cba96219610de3) with [bounded batching](https://github.com/Digital-Network-7/DN7-Relay/commit/3ca3a10959d4c893ce4596065a6251b2d3b6cba2e878e575ace46ae7aa4f3820). Both used the same Server release build at `503b5f2`. The Relay builds use Core `b490690`. Use the historical counter mode for both. Each cell shows original → batched. The 30 A run started with the original queue, 200 and 30 B started with batching. The file CPU measure spans the entire staircase. Pair time is the median of four wall-clock intervals. The last two columns use the 32-PTY step.

| Simulated Mbps | File CPU seconds | Pair ms | Echo p95 ms | Mixed echo p95 ms |
| --- | ---: | ---: | ---: | ---: |
| 30 A | 3.83 → 0.44 | 994.10 → 990.62 | 2.738 → 5.950 | 1.999 → 5.927 |
| 30 B | 3.78 → 0.45 | 987.05 → 990.37 | 2.839 → 5.922 | 2.526 → 6.139 |
| 200 | 1.82 → 0.51 | 507.54 → 509.46 | 5.480 → 2.899 | 2.228 → 2.960 |

All six runs completed with matching bytes, four verified pairs, 158 closes and no net descriptor increase in either Relay role. The file process used about 88% less CPU time in the two 30 Mbps trials and 72% less in the 200 Mbps trial. Both 30 Mbps trials also showed a higher p95 response time at 32 terminals. Each probe waits for the preceding probe to finish and samples can differ in number. These shared-host samples warrant further testing under constrained CPU before changing limits.

## Repeat with local revocation instrumentation

This series used release builds of [Relay 37bd1e9](https://github.com/Digital-Network-7/DN7-Relay/commit/37bd1e9494609815c86f1310349cee6580937d760a8cdf26b4f7c2a81f1e1afb) and [Server e2791c1](https://github.com/Digital-Network-7/DN7-Server/commit/e2791c1b9a1e8fd2f68ed12df8229bc9de69944c349572c73193708057488dbf) with their own Core locks. Legacy counter mode was disabled. Server `a5eb1f5` in the stack check has the same runtime sources and adds tests, documentation and CI changes.

The Candidate row reports an earlier two-hour observation on Relay `2e9f124` with instrumentation in progress and Server `c28f93b`. It predates the snapshot and duplicate-count fixes in `6518e5c`. Its measurements are excluded from the new build totals.

### Connections and revocations

Each run includes a baseline, four concurrency levels and another 100 serial opens and closes. Times below are in milliseconds.

| Mbps | PTYs | Echoes | Open p95 | Echo p95 | Delta | Mixed p95 | E2E revoke p99 | Pair p95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 30 | 1 | 23 | 90.618 | 1.203 | -0.685 | 3.647 | 1.106 | 992.475 |
| 30 | 8 | 176 | 89.171 | 2.919 | +1.031 | 2.998 | 0.879 | 989.932 |
| 30 | 16 | 352 | 89.526 | 4.311 | +2.423 | 4.373 | 1.330 | 994.857 |
| 30 | 32 | 704 | 93.900 | 5.514 | +3.626 | 5.564 | 1.383 | 980.305 |
| 200 | 1 | 15 | 92.575 | 1.488 | -0.272 | 0.514 | 1.723 | 506.812 |
| 200 | 8 | 112 | 90.655 | 2.455 | +0.695 | 1.029 | 1.150 | 504.531 |
| 200 | 16 | 240 | 89.277 | 6.842 | +5.082 | 1.530 | 6.483 | 507.439 |
| 200 | 32 | 480 | 93.544 | 4.246 | +2.486 | 2.241 | 1.103 | 505.142 |

- At 30 Mbps the baseline was 1.888 ms. For 158 local revocations, the p99 upper bound was 100 µs and the maximum was 127 µs. File payloads totalled 8,388,676 bytes each way. Descriptors went from 24 to a sampled peak of 126 and ended at 24.
- At 200 Mbps the baseline was 1.760 ms. For 158 local revocations, the p99 upper bound was 110 µs and the maximum was 110 µs. File payloads totalled 33,554,500 bytes each way. Descriptors went from 24 to a sampled peak of 126 and ended at 24.

### Periodic mixed load

The 30 Mbps software profile assigns 1 Mbps to terminals and 29 Mbps to files. Each run starts with a new baseline. The driver probes every five seconds, uploads and downloads 2,097,169 bytes each way every 30 seconds and adds probes during transfers. Times are in milliseconds except for the local revocation bounds in microseconds.

| Build | PTYs | Minutes | Echoes | Baseline p95 | Echo p95 | Delta | Mixed p95 | E2E revoke p99 | Local p99 bound µs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Candidate | 32 | 120 | 171168 | 1.813 | 6.220 | +4.407 | 6.031 | 3.717 | 111 |
| `37bd1e9` | 1 | 30 | 1393 | 1.875 | 1.438 | -0.437 | 1.234 | 4.910 | 87 |
| `37bd1e9` | 8 | 30 | 11048 | 1.122 | 2.642 | +1.520 | 2.248 | 3.851 | 138 |
| `37bd1e9` | 16 | 30 | 21744 | 1.281 | 3.649 | +2.368 | 3.195 | 3.985 | 72 |
| `37bd1e9` | 32 | 30 | 42496 | 1.433 | 5.594 | +4.161 | 5.256 | 3.178 | 149 |
| `37bd1e9` | 32 | 120 | 169536 | 1.369 | 5.705 | +4.336 | 5.264 | 3.621 | 98 |

Local revocations include the baseline terminal and one per PTY in the hold. With small samples the p99 can equal the maximum. Resource numbers sum the two Relay processes only. Peaks are sampled.

| Build | PTYs | Minutes | Pairs | Bytes each way | FD start / peak / end | RSS start / peak / end KiB | Pair 10 → last KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Candidate | 32 | 120 | 240 | 503320560 | 24 / 127 / 24 | 23104 / 37920 / 37920 | 37184 → 37840 |
| `37bd1e9` | 1 | 30 | 60 | 125830140 | 24 / 33 / 24 | 23232 / 30304 / 30304 | 29952 → 30304 |
| `37bd1e9` | 8 | 30 | 60 | 125830140 | 24 / 56 / 24 | 23248 / 31856 / 31856 | 31744 → 31856 |
| `37bd1e9` | 16 | 30 | 60 | 125830140 | 24 / 79 / 24 | 23216 / 33696 / 33696 | 33616 → 33696 |
| `37bd1e9` | 32 | 30 | 60 | 125830140 | 24 / 126 / 24 | 23248 / 37200 / 37200 | 37104 → 37200 |
| `37bd1e9` | 32 | 120 | 240 | 503320560 | 24 / 126 / 24 | 23232 / 37664 / 37664 | 36800 → 37520 |

The four separate half-hour holds on `37bd1e9` returned 76,681 complete echoes and 240 verified file pairs, totalling 503,320,560 bytes in each direction. The largest echo p95 increase over the respective baselines was 4.161 ms. No local revocation exceeded 100 ms.

All four descriptor counts returned to 24. RSS changed by +352, +112, +80, +96 KiB from pair 10 to the last pair in order of increasing concurrency. Memory after release remained above startup levels and warrants further observation. Other work on the shared host included cleaning separate debug build caches during the one-PTY hold.

A separate two-hour hold on the same build kept 32 PTYs open for 1,440 scheduled probe rounds and additional probes during 240 file pairs. It recorded 169,536 echoes at 5.705 ms p95. RSS changed by +720 KiB from pair 10 to the last pair. This run is excluded from the four half-hour totals.

## Remaining checks

Repeat on isolated two-core, 2 GB machines under connection bursts, sustained saturation, slow clients and memory pressure, including revocations. Verify regional capacity, wide-area latency and provider accounting separately before setting production limits.
