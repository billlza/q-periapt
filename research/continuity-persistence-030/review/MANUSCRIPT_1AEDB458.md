# 连续性论文复核（2026-12-02）

复核对象为 `paper/joc-persistent-recovery` 分支的 `1aedb458d65f2147bd7b5db32d7748a76ff6b7dc`。与 `47d74f7f` 相比，156 页正文 PDF 的 SHA-256 仍为 `6f20c85e926faec7df80044bcaf783104315c0c24226916e282ef4fd14eb0916`。从主入口实际可达的 51 份 TeX 文件也逐字节相同。新提交充实了数值与符号附件。投稿时需要把附件结果纳入第 6.2 节、附录和源码包，或明确指向随稿提交的补充材料。[当前正文](https://github.com/billlza/q-periapt/blob/1aedb458d65f2147bd7b5db32d7748a76ff6b7dc/paper/continuity/continuity.pdf) · [逐项复算](evidence/manuscript-1aedb458/READBACK.json)

| 项目 | 复验结果及投稿时应写明的口径 |
| --- | --- |
| 符号查询 | 原 Tamarin 终止记录为 27 项验证、13 项未完成。后续处置覆盖其中全部 13 项，分别为 11 个有限执行证书、1 个等价公式复用、1 个被反驳的旧不变量。原保密性证书为 508 步，使用 24 条已验证的可复用前提。 |
| 两个补充证书 | 在本机重新执行 Tamarin 无搜索复验。旧计数器不变量复现了 18 步反例，替代的计数器来源性质复现了 7 步证明。两份本机输出与输入的差异都仅有工具构建版本和编译时间两行。仓库中另一环境的复验保留了逐字节相同的输出。完整的 508 步证书沿用其归档记录。 |
| 有限数值界 | 精确有理数、CSV 和 TeX 表均复现原字节。独立 160 位十进制复算给出的共同上界仍为 A 组 $2^{-58}$、B 组 $2^{-38}$、C 组 $2^{-18}$。需要同时给出资源预算，以及外部普通原语优势上限 $2^{-64}$、两项各 $2^{-128}$ 的失败上限。新回归修正了根初始化需要的额外 8 次查询，三个公开配置的数值均未受影响。 |
| 原生 AEAD 输入 | 16,384 字节明文，加标签后的解密输入最多 16,400 字节。应用关联数据上限为 1,024 字节，完整原生编码还包含 142 字节，合计 1,166 字节。4,096 字节是该资源配置的上限。 |
| 第 45 页表 19 | 同进程文件后端的 16 对会话各 16 条消息，共 256 条。中位数 17.007 ms、P95 37.046 ms、P99 200.311 ms。计时结束于接收方返回已提交明文；完整服务的应用消费、ACK、网络、换钥和 Witness 有单独的计时结果。 |
| 调度与分母 | 七种配置乘七种调度为 49 个单元、98 份成对捕获。重试实验的 28 次执行对应 14 对。718 到 688 是相对减少约 4.18%。以 2,048 次机会为分母，交付率相差约 1.46 个百分点。延迟附件 README 中仍有旧的 42 次叙述。 |

这些结果分别对应原始机器搜索、有限证书、数值实例和应用实验。本文的主定理及其归约仍应接受独立密码学评审。该分支另附的《Proof-to-Byte》标注为历史未发表预印本，与上述连续性投稿稿具有不同的正文、实验和版本范围。[数值核验](https://github.com/billlza/q-periapt/blob/1aedb458d65f2147bd7b5db32d7748a76ff6b7dc/paper/continuity/artifacts/concrete-bounds/verification-20261202.md) · [符号处置](https://github.com/billlza/q-periapt/blob/1aedb458d65f2147bd7b5db32d7748a76ff6b7dc/paper/continuity/artifacts/symbolic-query-completion/README.md) · [历史预印本范围](https://github.com/billlza/q-periapt/blob/1aedb458d65f2147bd7b5db32d7748a76ff6b7dc/paper/continuity/artifacts/preprints/qperiapt/README.md)
