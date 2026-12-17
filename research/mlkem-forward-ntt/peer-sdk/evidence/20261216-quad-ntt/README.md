# Q-Periapt 0.3.0｜单次封装、正向 NTT 与 CodeQL

实验于 2026 年 12 月 16 日开始，部分 GitHub 任务在 17 日完成，时间均为 UTC。试验代码和原始计时记录保存在研究分支。当前开发提交保留原先的默认后端。

## 已提交的改动

[SDK #261](https://github.com/billlza/q-periapt/pull/261) 在 [7e2f2058](https://github.com/billlza/q-periapt/commit/7e2f205869186118f312333bacb51e61c0dea88f) 接入公钥单次解码。对 768 个系数逐项覆盖 0、3328、3329 和 4095，矩阵种子单独处理。开发版在未开启 AVX 分派的 x86_64-unknown-linux-gnu 上启用 `portable-one-shot` 后沿用 `runtime.encapsulate(peer, context)`。不需要构造预处理对象。116 项本地契约测试及[两种 Linux 架构的专项任务](https://github.com/billlza/q-periapt/actions/runs/49936969873)通过。

[105697bc](https://github.com/billlza/q-periapt/commit/105697bc0cfb07b3fb472841e163d20841ab9c42) 仅改动安装依赖的脚本和测试。[原作业](https://github.com/billlza/q-periapt/actions/runs/49936969986/job/153914892423)在 Ubuntu 域名解析暂时失败时中止。现在仅对已配置的主源、指定发行版及精确的临时解析错误刷新一次签名索引。共用初始截止时间，仅允许一次安装。混合错误、来源不符和持续故障会中止。ci/transcript.json 保留原始诊断回放。用本地替身重放同一诊断，原脚本退出 100，新脚本在第二次更新成功后仅安装一次，持续故障和混合错误均退出 100。可在装有 Bash 与 Git 的机器上运行 `python3 -ISB ci/replay.py ci/ci_apt.sh`。该回放只运行临时替身，不安装软件。新一轮 [PR 工作流](https://github.com/billlza/q-periapt/actions/runs/49939337720/job/153923495832)独立记录。ci/apt.patch 以 7e2f2058 为基准，sdk/261-single-decode.patch 以 bb9d16f5 为基准。

## 完整 SDK 的单次封装

[首轮](https://github.com/billlza/q-periapt/actions/runs/49936926355)和[复测](https://github.com/billlza/q-periapt/actions/runs/49937906273)对比同一功能开关下的两个独立发布构建。对照是 #261 的单次解码。候选在此基础上同时采用四路公开矩阵生成及正向 NTT 末层与乘法缓存融合，保留原逆变换。组合仍在研究分支。

| Linux x86-64 | 对照中位数 μs | 候选中位数 μs | 配对耗时降幅中位数 | 候选更快 |
| --- | ---: | ---: | ---: | ---: |
| GCC 首轮 | 82.3111 | 78.2095 | 4.9779% | 64/64 |
| GCC 复测 | 72.4034 | 71.0825 | 1.8869% | 62/64 |
| Clang 首轮 | 116.2355 | 114.5413 | 1.4706% | 61/64 |
| Clang 复测 | 116.8229 | 114.4977 | 1.7838% | 62/64 |

每次启动两个进程，共用 4,160 个不同接收方的公开密钥，预热一块后轮换 ABBA 和 BAAB。每块计时四批，每批 64 次。每个进程先完成 128 次往返校验。实际计时包含 ContextBound 下使用真实随机源的 Runtime::encapsulate，不计入公钥解析、策略加载、密钥生成和返回对象释放。共 65,536 次计时调用。每块分别计算 100 × (1 − 候选耗时 / 对照耗时)，再取中位数。不同运行器的绝对时间分开报告。首轮 Clang 完成计时和便携实现测试后，原生分派测试三项报告 CPU 或系统支持不足。原失败记录保留在 sdk/clang.log。复测拆分了便携计时和必须通过的原生分派验证。复测工作流 7 项全部通过。3 台 AMD EPYC 9V74 运行器均完成了 GCC 与 Clang 下各 36 项原生测试。

## 同一 SDK 内替换 ML-KEM 提供方

使用相同的 X25519、上下文和每组随机输入，仅切换 ML-KEM 的实现。每格是 64 个配对块的耗时降幅中位数，负数表示候选更慢。两轮共 98,304 次计时调用。该实验采用固定输入的 SDK 内部测试入口，和上面的真实随机源计时使用不同对照。

| Linux x86-64 | 上游便携 C | RustCrypto 0.3.8 | libcrux 0.0.8 |
| --- | ---: | ---: | ---: |
| GCC 首轮 | 9.2983% | −5.5195% | −7.7131% |
| GCC 复测 | 9.4269% | −5.6298% | −7.9368% |
| Clang 首轮 | 10.6653% | −3.6631% | −5.5835% |
| Clang 复测 | 11.0198% | −3.5614% | −5.5005% |

## 两项独立实验

[公开矩阵](https://github.com/billlza/q-periapt/actions/runs/49935866479)交错处理四个 SHAKE128 状态。其余矩阵项和额外挤出沿用标量路径。[正向 NTT](https://github.com/billlza/q-periapt/actions/runs/49936584280)利用 Montgomery 乘积低 16 位相同的性质分开相减高字，并将最后一级蝶形和乘法缓存合并。下表使用 ML-KEM-768 单算法封装计时，分别改变一项。每格合并 AB 和 BA 两种代码布局的 128 组配对。负值表示耗时上升。

| 平台 | 四路公开矩阵 | 正向 NTT 与缓存 |
| --- | ---: | ---: |
| Linux x86-64 GCC | 3.3842% | 4.3011% |
| Linux x86-64 Clang | 5.2045% | 4.2874% |
| Linux ARM64 GCC | −29.6632% | 1.1968% |
| Linux ARM64 Clang | −23.2401% | −0.0057% |
| 本机 Apple ARM64 Clang | 7.4201% | 0.0000% |

Linux ARM64 对四路矩阵的两组结果均有明显回退，因此保留原 ARM 路径。新逆变换相对仅优化正向的方案在 x86-64 上分别为 GCC −2.3483%、Clang 3.8422%，组合试验保留原逆变换。每个独立试验都对 UBSan 和优化构建做了 25 组 ACVP、12,800 次输出比较与 25 个非规范公钥验证。矩阵覆盖 2,048 个完整矩阵和 1,024 对置换输入。NTT 覆盖 128 个旋转因子、正负两种符号及 65,536 个有符号输入的笛卡尔积，以及 4,096 组正变换、缓存和逆变换的比较。

## 正向蝶形范围

ntt/bounds.py 直接从 17 的七位倒序幂生成 Montgomery 域旋转因子，逐项比对仓库的 zetas.inc。对每个位置用位集表示所有可能取值。第 k 层参与同一蝶形的两个位置来自不相交的原始系数子集，因此在输入取独立整数区间时，两个输入的可能取值可以任意配对。每次计算乘积集合后对左侧位集逐个平移并取并集，保留所有空隙。逐层归纳给出各坐标的精确可达集合。它描述输入区间内的多项式，未要求存在生成特定多项式的随机种子。

| 输入绝对值上限 | 第 1 层 | 第 2 层 | 第 3 层 | 第 4 层 | 第 5 层 | 第 6 层 | 第 7 层 | 乘法缓存 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | 1602 | 3180 | 4888 | 6630 | 8435 | 10231 | 12127 | 1963 |
| 3328 | 5030 | 6797 | 8519 | 10373 | 12264 | 14129 | 16117 | 2059 |

所有值均在 int16_t 范围内。ntt/bounds.json 保存第七层正负端点的四组具体输入。ntt/check_bounds.py 在两种编译配置下对照上游和候选的完整多项式、缓存及端点。这些结果限定于本次正向变换，未评价完整二进制的侧信道性质。

## CodeQL 与 Android

[#258 的 24f0fafa](https://github.com/billlza/q-periapt/commit/24f0fafab77f33ae0af8e0755908cacd32663485) 将 macOS Rust 数据库的路径、指标和宏调用合并为一条查询，保留其他平台的独立查询和原有发布检查。codeql/profile.patch 以 9ad2b931 为基准。

- 在 [#247 的成对试验](https://github.com/billlza/q-periapt/actions/runs/49928066159)中，查询与解码从 495.509 秒降至 388.579 秒，交换顺序后从 450.874 秒降至 411.016 秒。降幅分别为 21.58% 和 8.84%，只覆盖这一阶段。
- 在 [#249 的数据库](https://github.com/billlza/q-periapt/actions/runs/49936191913/job/153912195846)上，采集、校验及 JSON 写出合计 335.818 秒。1,266 行路径、27 行指标、44,911 行宏调用与原结果按内容和出现次数比较全部一致。路径及指标的字节一致，宏调用文件的字节不同。每份新记录仍须绑定自己的文件摘要。保留了逐行比较脚本及作业回执，离线包中未包含整个数据库。
- 176 项本地针对性测试通过。扩大到 500 项后，Mac 上 480 项通过，10 项跳过，10 项需要 Linux x86-64。[Linux 对相同提交的完整复测](https://github.com/billlza/q-periapt/actions/runs/49938669212/job/153920680207)为 500 项全部通过。当前分支的 1,269 份 Rust 源文件仍需在集成工作流中测量。
- [#260 的独立 Android 复验](https://github.com/billlza/q-periapt/actions/runs/49927683804)固定到同一测试合并提交 07b7fdfd，六个任务通过。原任务在模拟器的 system_server 崩溃后失败。复验没有改变原 PR 的状态。

## 合入情况

pull-requests.json 记录本次 22 个开放 PR 的提交、检查数量和失败链接。#249、#247、#254 仍有检查排队。#242 全绿，已是 #249 的祖先，对 main 的测试合并不改变文件。#244 的 Swift 修复已在 #249 上验过，旧的覆盖率汇总缺上游分片。#236 的 Kotlin 2.5.0 升级仍受提取器版本限制。未合并、发版或变更默认后端。

[安装脚本与边界检查的 Linux 作业](https://github.com/billlza/q-periapt/actions/runs/49939460221)和 [#261 的账户交换作业](https://github.com/billlza/q-periapt/actions/runs/49939337720/job/153923495832)在此次快照时仍排队。后续状态以作业链接为准。

## 离线复核

paired.csv 含 1,024 个配对块。A 表示本行的参照实现，B 表示组合候选，顺序列记录计时次序。quartiles.csv 按入口、编译器、轮次和对照分组，列出中位数及四分位数，采用包含首尾样本的线性插值。public 对应真实随机源，fixture 对应固定输入。不同表中各自的降幅不能相加。

解压后在根目录运行 `python3 -ISB verify.py`，使用 Python 3.11 或更高版本。程序会检查全部文件清单、重算计时统计与可达集合，并核对 CI 回执。GitHub 原始制品及其摘要见各目录中的来源记录。若需重新编译，可在 [组合试验提交](https://github.com/billlza/q-periapt/tree/8d823240c21fb36b56def76c2459ac795360a327/research/mlkem-forward-ntt/peer-sdk/quad-forward) 对应的完整仓库下复现 sdk/quad-forward.yml 中的构建。运行 `python3 -ISB ntt/check_bounds.py /path/to/q-periapt clang` 可核对四个端点。
