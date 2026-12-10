# Linux 数据面基准（2026-12-07）

## 环境

- AMD Ryzen 7 255，8 个物理核和 16 个逻辑 CPU。Linux `7.3.6-zen1-2-zen`，iperf3 `3.22.1`，perf `7.3.8-1`。测试虚拟接口 MTU 1280，外层为路由连接的 IPv4 veth，内层为 IPv6。
- 发送端、接收端和 Coordinator 分别固定在 CPU `2-3`、`4-5`、`6`，均使用 `performance` governor。宿主仍运行后台负载。逐次接收吞吐使用 `iperf3` 接收侧数据，`perf` 周期统计覆盖 CPU `2-5`，包括客户端、服务端、隧道和这些核心上的其他工作。
- 每个样本预热 1 秒。受控 UDP 分别用 1232 B 载荷以 50 Mbit/s 发送、64 B 载荷以 5 Mbit/s 发送。饱和 UDP 使用不限速发送，统计接收吞吐和丢包。并行 ICMP 负载探针每 10 ms 发送一次，p99 使用收到的回复。
- 对 fuckipv6，`direct_at_end` 表示测试结束时两端均报告同一个目标 peer 的最近发送路径为直连、端点匹配测试 underlay，且测试前后双向 P2P 包计数有增长。对 wireguard-go，单一配置 peer 的双向 WireGuard 流量计数均增长。fuckipv6 的快照判定只覆盖结束状态和区间计数，缺少全程回退包计数。

## 3 × 10 秒诊断

[results.json](results.json)保存改动前 `6876bbf` 和较早候选构建的 36 次逐次记录。较早构建早于 `02fc330` 中 IPv4/IPv6 共用出站队列和 TUN 写入临时缓冲复用的收尾工作。

下表只汇总 `direct_at_end=true` 的样本。基线有 5 次结束时报告中继，较早候选的 18 次均通过结束状态检查。排除的样本仍保存在数据文件中。

| 用例 | 改动前接收中位数（Mbit/s） | 较早候选接收中位数（Mbit/s） |
|---|---:|---:|
| TCP 1 流 | 395.00 | 1105.27 |
| TCP 8 流 | 372.44 | 964.16 |
| UDP 1232 B 饱和 | 443.21 | 986.81 |
| UDP 64 B 饱和 | 28.81 | 72.70 |

TCP 1 流及 8 流的 cycles/byte 中位数分别从 `277.2` 降至 `90.7`、从 `499.4` 降至 `109.5`。较早候选的 6 次受控 UDP 测试全部零丢包。

## 复现

用 `cargo build --release --locked --no-default-features -p fuckipv6-client` 构建每个提交。为每个提交保留独立二进制。逐个运行，固定相同 CPU 和 governor。

```bash
sudo env FIP6_BENCH_BIN=/path/to/fuckipv6 FIP6_BENCH_RUNS=5 FIP6_BENCH_DURATION=30 \
  scripts/test-w12-p2p-invite-netns.sh
sudo env FIP6_BENCH_IMPL=wireguard-go WG_GO_BIN=/path/to/wireguard-go \
  FIP6_BENCH_RUNS=5 FIP6_BENCH_DURATION=30 scripts/test-w12-p2p-invite-netns.sh
```

支持 `dataplane_metrics` 的版本可增加 `FIP6_BENCH_METRICS=1`。脚本会读取经过认证的本地 IPC，并通过用例前后的 relay、UDP、队列、缓冲池、TUN 错误及 crypto 计数检查数据路径。

脚本在输出的 `workdir` 中保留 iperf3 JSON、perf 计数、ICMP 记录和路径快照。工作目录还含临时身份与邀请数据。发布基准时仅提取测试数值和必要的运行设置。历史 `scripts/bench-dataplane.sh` 的 fuckipv6 启动入口使用旧版配置接口，本次从当前生产入口运行。

## TUN offload 对照

[offload-ab.json](offload-ab.json)记录 `02fc330` 同一个二进制开启和关闭 TUN offload 的结果。每种配置测试 3×8 秒，发送端绑定 CPU 0，接收端绑定 CPU 1 和 7，Coordinator 绑定 CPU 8。外层 UDP offload 保持开启。用 `perf` tracepoint 按进程和 TUN 文件描述符统计 `read`、`readv`、`write`、`writev` 的调用尝试次数。

| 用例 | TUN offload 关闭 → 开启的接收吞吐中位数 | 发送端 TUN 读取调用中位数 | 接收端 TUN 写入调用中位数 |
|---|---:|---:|---:|
| TCP 1 流 | 1114 → 1608 Mbit/s | 1,042,691 → 32,916 | 1,037,099 → 75,618 |
| TCP 8 流 | 1000 → 1477 Mbit/s | 939,345 → 75,064 | 931,525 → 115,140 |

开启组的第一个 TCP 单流样本只有 40.43 Mbit/s。该样本的 `perf record` 在退出阶段卡住，已终止，结果仍保留在逐次记录中。两个组各有 6 个样本，结束时两端均报告直连。饱和探针的 p99 依赖发送成功率和包丢失，本实验同时保留发送、回复次数与吞吐。

## 5 × 30 秒基线和第一阶段优化

[baseline-5x30.json](baseline-5x30.json) 与 [candidate-5x30.json](candidate-5x30.json) 对应 `6876bbf` 和 `02fc330`。两组共 60 个样本均通过结束状态的直连检查。基线脚本在最后一个用例和末次负载写入完成后，因脚本文件在运行期间被改写而返回 shell 解析错误。30 份 iperf3、路径断言、计数与延迟记录均已保存，命名空间已清理。

单位为 Mbit/s，表中给出中位数及最小值至最大值。

| 用例 | `6876bbf` | `02fc330` |
|---|---:|---:|
| TCP 1 流 | 494.44 [195.60, 737.68] | 1990.92 [1684.96, 2002.29] |
| TCP 8 流 | 541.88 [341.13, 763.83] | 1847.49 [1515.66, 1863.04] |
| UDP 1232 B 饱和 | 632.08 [203.70, 744.24] | 1384.44 [1267.00, 1400.07] |
| UDP 64 B 饱和 | 35.16 [27.85, 40.66] | 102.38 [97.77, 108.14] |
| UDP 1232 B / 50 Mbit/s | 50.00 [50.00, 50.00] | 50.00 [50.00, 50.00] |
| UDP 64 B / 5 Mbit/s | 5.00 [5.00, 5.00] | 5.00 [5.00, 5.00] |

TCP 1 流与 8 流的 cycles/byte 中位数从 `194.7` 与 `180.7` 降至 `47.0` 与 `55.5`。两组共 20 个受控 UDP 用例零丢包。`02fc330` 的 1232 B 和 64 B 饱和 UDP 丢包范围分别为 `40.73%–44.14%` 和 `63.26%–64.08%`。宿主负载和接收吞吐逐次记录在数据文件中。

## WireGuard 对照与主机写入批处理

[wireguard-go-5x30.json](wireguard-go-5x30.json)对应 `wireguard-go v0.0.20250522`，Go 模块版本 `v0.0.0-20250521234502-f333402bd9cb`，二进制 SHA256 `96acc7c435b7b6e450758d84faeb79677df3a394e95610427c5c29ff45cb0af8`。30 个样本使用 CPU `2-3` 和 `4-5` 并通过双向流量计数检查。首轮和第二轮的部分用例结束后，外层运行会话中断。剩余用例在原有两个 WireGuard 进程、iperf3 服务、命名空间和绑核下补齐，每个用例保留五个独立的完整样本。

[hostbatch-alt-5x30.json](hostbatch-alt-5x30.json)对应 `c7cb747`，二进制 SHA256 `01151e7dcb4cef4ba2e9d4df522f74471a248212fe3a2c5bc5683476e5fcb50f`。该组将发送端绑定到 CPU `0-1`，接收端绑定到 CPU `7,15`，Coordinator 绑定到 CPU `6`。CPU `7,15` 是同一物理核的两个逻辑线程。30 个样本均在结束时报告直连，且两端的 relay 和 UDP 回退计数没有增加。单流与 8 流的接收中位数分别为 1706 和 1494 Mbit/s。两种受控 UDP 的 10 个样本均零丢包。

`runtime_metrics` 依次保存用例前的节点 1 和节点 2，再保存用例后的节点 1 和节点 2。每个快照仅含全局及数据面计数。`no_relay_observed=true` 要求两端在测量区间均有 UDP 收发增长，且 relay 尝试数与 UDP 回退包数保持一致。结合 `direct_at_end` 可确认测试后的 peer、端点和区间内的路径计数。

## 5 × 30 秒最终同核对照

[tun-udp-5x30.json](tun-udp-5x30.json)对应 `d2d8005`，二进制 SHA256 `0e1cbaac1c2d3e434bbfcf74af8d8b40db0e9c7ea84f3d8fcba974e7000bdceb`。发送端、接收端和 Coordinator 使用 CPU `2-3`、`4-5`、`6`。该组 30 个样本全部满足 `direct_at_end=true` 和 `no_relay_observed=true`。表内为接收吞吐中位数和范围，单位 Mbit/s。

| 用例 | `6876bbf` | `d2d8005` | wireguard-go |
|---|---:|---:|---:|
| TCP 1 流 | 494.44 [195.60, 737.68] | 1875.39 [1871.88, 1974.85] | 3374.47 [3037.11, 3607.84] |
| TCP 8 流 | 541.88 [341.13, 763.83] | 1836.82 [1497.17, 1856.40] | 3509.96 [1648.67, 3858.07] |
| UDP 1232 B 饱和 | 632.08 [203.70, 744.24] | 1364.95 [1276.05, 1437.65] | 883.31 [569.28, 924.22] |
| UDP 64 B 饱和 | 35.16 [27.85, 40.66] | 120.44 [117.72, 124.88] | 49.57 [32.96, 52.41] |
| UDP 1232 B / 50 Mbit/s | 50.00 [50.00, 50.00] | 50.00 [50.00, 50.00] | 50.00 [49.97, 50.00] |
| UDP 64 B / 5 Mbit/s | 5.00 [5.00, 5.00] | 5.00 [5.00, 5.00] | 5.00 [5.00, 5.00] |

TCP 单流和 8 流的 cycles/byte 中位数从 `194.7` 与 `180.7` 降至 `48.9` 与 `55.8`，wireguard-go 为 `23.0` 与 `24.5`。`d2d8005` 的 1232 B 与 64 B 饱和 UDP 丢包范围为 `44.46%–45.97%` 与 `57.27%–58.09%`，10 次受控 UDP 全部零丢包。64 B 饱和 UDP 的接收端 TUN 交接队列每次拒收 53,243–80,504 包，设备写入失败、认证入站队列满及发送端出站队列满均为零。该用例的端到端丢包中位数为 9,665,422 包。

宿主仍有其他负载，逐次的开始与结束 load average 随样本保存。cycles/byte 包含被测 CPU 上的用户态和内核态周期。内核 WireGuard 探测在隔离命名空间中返回 `Unknown device type`，同拓扑对照使用 wireguard-go。

## 短跑参数扫描

[parameter-sweep.json](parameter-sweep.json)记录 `d2d8005` 的 2 × 6 秒扫描。发送端、接收端和 Coordinator 分别使用 CPU `0-1`、`7,15`、`9`。默认 `udp_batch_size=32`、`inbound_queue_capacity=1024`，此绑核下自动配置 1 个 crypto worker。覆盖配置通过本地 IPC 应用，节点重新启动后采样。短跑使用 `FIP6_BENCH_CASES` 选择用例，附加采集 `cycles:u`、`cycles:k`、`cache-misses`、`context-switches`、`cpu-migrations` 和 `page-faults`。

| 配置 | TCP 1 流 Mbit/s | TCP 8 流 Mbit/s | UDP 64 B Mbit/s | TCP 8 流探针 p99 |
|---|---:|---:|---:|---:|
| UDP batch 1 | 720 | 751 | 32.37 | 196.5 ms |
| UDP batch 8 | 1042 | 923 | 92.51 | 3.68 ms |
| 默认 UDP batch 32 | 1844 | 1677 | 122.83 | 6.26 ms |
| UDP batch 128 | 2304 | 2361 | 89.86 | 67.4 ms |
| crypto workers 2 | 2070 | 1781 | 116.35 | 4.40 ms |
| 认证入站队列 256 | 1807 | 1641 | 115.96 | 4.36 ms |

默认配置的 TCP 1、2、4、8 流分别为 1844、1818、1770 和 1677 Mbit/s。TCP 8 流的加密并行任务数中位数为 81,493，串行任务数中位数为 96,452。双 worker 分别为 89,803 和 105,511，两组的过载任务均为零。TCP 8 流的被测 CPU 内核周期占比约为 52%。UDP batch 128 提高了这组短跑的多流吞吐，也增加了探针延迟并降低了小包吞吐。正式长跑使用默认配置。

表内 40 个样本全部满足直连和零回退检查。第一次默认配置测试的 10 个样本走了中继，作为 `default-relay` 保存在原始数据中。部分覆盖配置的预热尝试也经过重试，直连后才进入计时。

## 受控 TCP 并发

[peer-distribution.json](peer-distribution.json)保存 `d2d8005` 的 2 × 6 秒并发对照。三个普通成员分别通过正式邀请加入。发送端使用 CPU `0-1`，两个接收端共享 CPU `7,15`，Coordinator 使用 CPU `9`。单 peer 测试把 1、2、4 或 8 条流发给一个成员，双 peer 测试平均分配 2、4 或 8 条流。所有用例的 TCP 发送目标合计 600 Mbit/s，14 个用例均通过直连和零回退检查。

| TCP 流数 | 单 peer cycles/byte | 双 peer cycles/byte |
|---|---:|---:|
| 1 | 66.94 | |
| 2 | 63.66 | 67.19 |
| 4 | 63.65 | 67.28 |
| 8 | 65.51 | 67.86 |

两组都达到约 600 Mbit/s。在此固定总流量和共享接收 CPU 下，分流后的周期成本略高。`coordinator-receiver` 保留了早期将 Coordinator 当作第二接收端的尝试，其中双接收端的 6 个样本未通过严格 UDP 路径检查。

## UDP TUN offload 调用次数

[tun-udp-profile.json](tun-udp-profile.json)保存 `d2d8005` 在 CPU `2-3` 和 `4-5` 的两组 2 × 6 秒诊断。外层 UDP offload 保持开启。按节点 PID 和 TUN 文件描述符统计 `read`、`readv`、`write`、`writev` 调用，包含失败和重试。64 B UDP 使用普通 iperf3 UDP 发送，观测收益主要来自接收侧聚合。

| 64 B 饱和 UDP | TUN offload 关闭 | TUN offload 开启 |
|---|---:|---:|
| 接收吞吐中位数 | 80.72 Mbit/s | 116.30 Mbit/s |
| cycles/byte 中位数 | 1413.6 | 894.0 |
| 发送端 TUN 读取调用中位数 | 1,734,528 | 1,760,687 |
| 接收端 TUN 写入调用中位数 | 1,233,249 | 72,327 |

短跑结果同时包含两个 TCP 8 流开启组样本。所有保存样本均满足直连和零回退检查。首次两种配置均在走中继时开始采样，复测在两端报告直连后开始计时。两组共享 CPU 绑核和测量设置，宿主负载随样本保存。

TCP 8 流另采集了 `perf record -g` 调用栈。调用栈符号化超时，本文的 CPU 量化使用 `perf stat` 和数据面计数。


## TUN 背压和 NAPI 探索（2026-12-08）

[`backpressure-smoke-2026-12-08.json`](backpressure-smoke-2026-12-08.json)记录了 TUN `IFF_BACKPRESSURE` 与 `txqueuelen=128` 的 1 × 8 秒短 A/B，以及 `IFF_NAPI` 的一次有效探索样本。背压样本表明在该拓扑下，开启背压时 64 B 饱和 UDP 的接收端丢包和 ICMP 探针丢失显著低于关闭背压时；但 1 个样本不足以验收吞吐变化，且接收 UDP socket 仍记录 `Udp6RcvbufErrors`。TUN NAPI 的短样本未显示可重复的 TCP/延迟收益，因此目前仅保留为显式 opt-in，不默认启用。该文件明确区分 TUN/P2P 丢包计数与 iperf 接收 socket 丢包。

## 2026-12-08 ChaCha20-Poly1305 与丢包诊断

[aead-loss-5x30-2026-12-08.json](aead-loss-5x30-2026-12-08.json) 保存逐次结果。`final-1` 为最终构建的 20 个同核 30 秒样本，`final-controlled-1` 为同构建的 4 个受控 UDP 短样本。`baseline` 是在 `f930a91` 工作区构建的单次短跑，`candidate` 是仍经单 worker 交接的中间构建。各组共享构建时工作区中已有的客户端和成员资料改动。`wg` 使用本轮本地重编的 wireguard-go，对比其历史 5 × 30 秒记录时以二进制 SHA256 区分。排空探针使用 CPU `0-1`、`6-7` 和 `8`，在正式长跑期间使用独立网络命名空间。宿主负载以及不同采样时间均可能影响跨组对照。

```bash
cargo build --locked --release -p fuckipv6-client --bin fuckipv6
sudo env FIP6_BENCH_RUNS=5 FIP6_BENCH_DURATION=30 \
  FIP6_BENCH_CASES='tcp1 tcp8 udp64 udp_mtu' FIP6_BENCH_METRICS=1 \
  FIP6_BENCH_REQUIRE_ZERO_LOSS=1 bash scripts/test-w12-p2p-invite-netns.sh
```

运行器确认双向直连后开始采样。TCP 忽略首秒，UDP 无省略阶段，便于比较总收发数据报。UDP 缺口按总收发字节除以有效负载大小计算，同时记录 iperf3 的序列缺口。收发差包括测试结束时未交付到应用的尾部数据。ICMP 缺口按发出的探针数减去收到的回复数计算。严格接受门还要求 TCP 重传为 0、两端 IPv4/IPv6 UDP 接收缓冲错误不增加、softnet/qdisc/应用错误及队列丢弃不增加，并保持直连且没有数据中继回退。基准目录中的统计抽取了必要字段，原始日志仍在测试机器的隔离工作目录。


## 2026-12-10 endpoint recovery and receive-burst diagnostics

[two-worker-smoke-2026-12-10.json](two-worker-smoke-2026-12-10.json) contains a strict 2 × 8 second smoke for the Pong-authenticated endpoint recovery, a per-socket forced UDP receive buffer, and automatic crypto worker count equal to available CPU affinity (capped at 8). Exact sequence-numbered UDP and ICMP each had zero gaps in those eight short samples; TCP 1/8 flow throughput averaged 3.423/3.519 Gbit/s with zero TCP retransmits in the two samples per case. An unrelated UI TypeScript/Vitest build was active, so these are not controlled wireguard-go comparisons and p99 remains above the low-latency target.

[qdisc-sweep-2026-12-10.json](qdisc-sweep-2026-12-10.json) records exploratory 2 × 8 second samples under `fq_codel target 5ms`, `fq_codel target 20ms`, and `fq`. The plain `fq` queue avoids qdisc drops in the observed samples but accumulates severe queueing/loss under 64-byte saturation; the short 20ms samples do not establish that target as a production default. See `性能问题.md` §10.9 for interpretation and limits.

[two-worker-tcp-matched-2026-12-10.json](two-worker-tcp-matched-2026-12-10.json) and [wg-tcp-matched-2026-12-10.json](wg-tcp-matched-2026-12-10.json) preserve sequential 3 × 15 second TCP1/TCP8 runs with the same script and affinity. The candidate showed much lower TCP8 retransmissions and comparable ICMP p99 in these runs, but lower median throughput and residual probe/socket losses. The order was implementation-by-implementation rather than randomized/interleaved, so the comparison remains exploratory.

[`strict-receive-2026-12-10.json`](strict-receive-2026-12-10.json) consolidates the subsequent three-run strict UDP64/UDP-MTU/TCP1/TCP8 matrix, a serial `wireguard-go v0.0.20250522` throughput reference, and two rejected experiments. The selected `6af11fbd` build had zero sequence-numbered UDP/ICMP gaps across 33,628,736 UDP datagrams and 16,696 probes. TCP1/TCP8 medians were 3.486/3.476 Gbit/s, or 88.9%/83.9% of the serial wireguard-go medians; TCP8 p99 was 46.4 ms. The wireguard-go TCP8 samples themselves had 11 probe losses, 9,146–16,228 TCP retransmissions and 1,666 IPv4 UDP receive-buffer errors, so they are throughput references, not zero-loss controls. Enabling opt-in TUN NAPI caused one UDP-MTU run to lose 36,108 datagrams and 22 probes; batching outbound queue reservations did not yield a repeatable throughput gain. Neither experiment is retained as a default.

The same file also includes a rejected UDP batch-size 64 run. It raised TCP1/TCP8 medians to 4.200/4.207 Gbit/s and UDP-MTU to 2.750 Gbit/s, but reduced UDP64 from 0.255 to 0.189 Gbit/s and lost one ICMP probe under TCP8. The default remains 32 because the 64-datagram setting did not meet the strict zero-loss gate and regressed small-packet throughput.

With UDP batch size 32 retained, reducing the authenticated ingress queue default to 1,024 (with the bounded producer waiting for capacity) passed all 12 strict samples. UDP64/UDP-MTU delivered 31,467,264 sequence-numbered datagrams and TCP/UDP cases delivered 16,749 ICMP probes with zero gaps. TCP1/TCP8 medians were 3.441/3.401 Gbit/s; TCP8 p99 improved from 46.4 to 36.6 ms versus the 4,096-entry run, at about 2% lower TCP throughput. No TCP retransmits, socket-buffer errors, qdisc drops or queue drops were observed. The queue remained bounded and TCP8 reached depth 1,024 in two samples, without loss.

[tcp8-soak-failure-2026-12-10.json](tcp8-soak-failure-2026-12-10.json) records follow-up TCP8 runs after the signaling-rekey endpoint fix. The previous 120-second run's ICMP-only gate falsely passed despite 11,150 TCP retransmits and 357 IPv4 UDP receive-buffer errors. The stricter gate now rejects both; two shorter runs recorded 1,440/1,188 retransmits and 45/39 receive-buffer errors despite zero ICMP loss. All samples were direct with no relay fallback, and application queue/qdisc/softnet drops stayed at zero. The receiving authenticated queue reached its 1,024 packet cap. Runtime metrics showed one AEAD worker on both nodes even though the 10-second run captured two-CPU affinity masks; the discrepancy is under investigation. These runs do not meet zero-loss or low-latency acceptance.
