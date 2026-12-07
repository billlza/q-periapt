# 0.3.0 合并后 CI 复验

开发提交 `c6030b8afaa4b0d5601a3f29fa8bcfc478e922a4` 的正式 Witness 时钟和四项应用指标见原验收报告。这里跟踪同一提交完整 CI 中的失败作业。 [原验收报告](https://github.com/billlza/q-periapt/blob/e1b58b12b5ae4dd601571a4577e118c2464deff3/research/continuity-persistence-030/service/maintenance/OPERATORS_AND_PUBLICATION.md)

## 32 设备账户容量

Linux x86-64、Rust 1.90.0、Debug 模式的完整容量用例在首次运行中结束于建立原会话的应答步骤。日志记录了 32 名成员的身份准备和锚点客户端的请求期限错误。该夹具给每个已签名请求 3 秒。正式 Witness 的换钥及交付阶段另有 30 秒期限。 [首次失败](https://github.com/billlza/q-periapt/actions/runs/47748649118/job/146396171900)

| 完整用例 | 编译源码 | 32 个原会话及整组场景 | 整组用时 |
|---|---|---|---:|
| 合并后首轮 | `c6030b8a` | 失败 | 在建连阶段超时 |
| #222 | `4bdeea61` | 通过 | 2166.3 秒 |
| #223 | `465b6b0a` | 通过 | 2793.6 秒 |
| 合并后，Rust 1.98.1 | `c6030b8a` | 通过 | 2438.2 秒 |
| 合并后的原样单项复验，Rust 1.90.0 | `c6030b8a` | 通过 | 2169.5 秒 |

单项复验直接检出合并提交，沿用原测试名、完整 32 设备场景、全部特性和原请求期限。两个 PR 和合并提交共享同一套连续性、存储和密码后端源码。 [完整原样复验](https://github.com/billlza/q-periapt/actions/runs/47751162217)

## 3 秒请求的耗时分布

另一台原生 x86-64 运行器在完整 32 设备建连过程中记录 2,640 次成功请求。原始夹具的进程内承载器调用实际持久化的 AnchorStore。以下是客户端原有四个期限检查点之间的单次用时。首次超时运行只写出了期限错误。 [分段运行](https://github.com/billlza/q-periapt/actions/runs/47752098117)

| 阶段 | P50 | P95 | 最大 |
|---|---:|---:|---:|
| 生成已签名请求 | 1.146 ms | 3.248 ms | 9.317 ms |
| 承载器及 Witness | 33.056 ms | 79.264 ms | 84.474 ms |
| 验证完整签名应答 | 0.422 ms | 0.444 ms | 0.681 ms |
| 整次请求 | 34.889 ms | 81.269 ms | 86.764 ms |

对同一 32 设备建连工作负载再测量 Witness 内部各阶段，保留逐次请求验签、应答验签、状态认证和原有持久化。共观察 2,640 个服务调用，下面给出中位数。两次诊断与原样完整用例分别保存。 [Witness 内部测量](https://github.com/billlza/q-periapt/actions/runs/47753161058)

| 服务阶段 | 更新状态 | 状态无变更 |
|---|---:|---:|
| 读取并认证状态映像 | 29.897 ms | 29.921 ms |
| 其中的映像认证码 | 0.079 ms | 0.078 ms |
| 其中的结构解码 | 15.133 ms | 14.945 ms |
| 其中的整幅摘要及适用的交接验证 | 14.794 ms | 14.773 ms |
| 验证请求身份 | 0.522 ms | 0.518 ms |
| 状态编码及持久化提交 | 44.650 ms | 0.000 ms |
| 生成签名应答 | 1.116 ms | 1.067 ms |
| 服务总耗时 | 76.739 ms | 31.575 ms |

更新状态的请求为 768 次，状态无变更的请求为 1,872 次。初次超时的运行器记录为 AMD EPYC 9V74，#223 在同型号运行器上完成了全部场景。两次分段计时均采用 Intel Xeon 6975P-C。首轮具体哪一个检查点超时仍未定位。

## Android API 23、4 KiB

首轮在构建 Maven SDK 消费程序时，Maven Central 对 15 个不同的依赖地址返回 HTTP 429。单项复验从原 CI 取回同一 AAR 和清单，核对原始归档、AAR 和清单的 SHA-256，在 API 23、4 KiB 的 x86-64 ART 环境中执行完整及精简两种混淆应用。随后在另一台 Linux 运行器独立验证两个导出 APK 的证据。 [首次作业](https://github.com/billlza/q-periapt/actions/runs/47748649118/job/146402529155) · [原 AAR 运行](https://github.com/billlza/q-periapt/actions/runs/47751669333) · [独立 APK 读回](https://github.com/billlza/q-periapt/actions/runs/47753899015)

完整 CI 状态以 2026-12-07T05:23:08.809663+00:00 的 GitHub 记录为准。快照保存所有失败作业和运行中、排队及成功项数量。 [合并后 CI](https://github.com/billlza/q-periapt/actions/runs/47748649118)

解压旁边的 `CI_READBACK.zip` 并运行 `python3 -B verify.py`，可重新计算请求计时分布、核对完整容量日志、Maven 429 记录、原 AAR 摘要及独立 APK 验证报告。
