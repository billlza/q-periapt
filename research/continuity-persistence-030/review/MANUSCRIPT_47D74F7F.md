# 投稿稿与新证明附件的核对

核对对象是论文分支提交 `47d74f7f557d3302bc24eea75d3cd50d1624dc9a`。这份 PDF 共 156 页，SHA-256 为 `6f20c85e926faec7df80044bcaf783104315c0c24226916e282ef4fd14eb0916`。桌面供审阅的 PDF 共 133 页。两份稿件的表号和页码已经不同。[当前 PDF](https://github.com/billlza/q-periapt/blob/47d74f7f557d3302bc24eea75d3cd50d1624dc9a/paper/continuity/continuity.pdf) · [复算记录](evidence/manuscript-47d74f7f.json)

## 投稿前先统一正文、证明附件和源码包

该提交新增了有限数值界和符号查询处理结果。主文的 51 个可达 TeX 文件中没有这两节。当前 PDF 和主入口与上一提交 `fd37457c` 的 Git blob 完全相同。第 31 页和第 153 页仍报告原 Tamarin 运行的 27 项已验证、13 项未完成。这个历史结果应保留，加上新附件的处理结果和方法，并同步更新投稿说明和从主文生成的源码包。第 31 页的第 6.2 节尤其需要更新。[主文入口](https://github.com/billlza/q-periapt/blob/47d74f7f557d3302bc24eea75d3cd50d1624dc9a/paper/continuity/main.tex#L89) · [投稿说明](https://github.com/billlza/q-periapt/blob/47d74f7f557d3302bc24eea75d3cd50d1624dc9a/paper/continuity/notes/SUBMISSION_READINESS.md#L58)

新的验证器逐项复现了 13 个处置结果。11 个存在命题有经检查的有限执行证书，1 个命题与已有证明的公式相同，1 个旧的全轨迹不变量有反例。修正后的计数器不变量有单独的规则归纳论证。建议在正文分别列出原始自动搜索结果、证书、逻辑转移与反驳。把总数写成“40 项全部由 Tamarin 证明”会误报工具、方法以及那个被反驳的命题。[符号查询记录](https://github.com/billlza/q-periapt/blob/47d74f7f557d3302bc24eea75d3cd50d1624dc9a/paper/continuity/artifacts/symbolic-query-completion/README.md)

有限界的精确有理数计算重新生成了逐字节相同的 JSON、CSV 和 TeX 表。独立的 160 位十进制算术检查也通过。A、B、C 三组对指定消息的保密性与完整性上界分别可取 $2^{-58}$、$2^{-38}$ 和 $2^{-18}$。引用时须同时给出各组的执行预算、外部原语优势上限 $2^{-64}$ 和两项失败概率上限 $2^{-128}$。这些输入值由实例声明。验证范围包括算术和原生输入语言，计算归约仍需密码学同行评审。[数值界与输入](https://github.com/billlza/q-periapt/blob/47d74f7f557d3302bc24eea75d3cd50d1624dc9a/paper/continuity/artifacts/concrete-bounds/README.md)

## 服务计时与论文数字

| 当前稿位置 | 复算结果 | 建议表述 |
| --- | --- | --- |
| 第 45 页表 19 | 16 对会话，每对 16 条，共 256 条。均值 24.531 ms，中位数 17.007 ms，P95 37.046 ms，P99 200.311 ms，最大值 257.105 ms。 | P99 是第 254 个有序观测。计时从分配消息 ID 之前到接收方返回已提交明文，收发双方在同一进程内。应用消费、ACK、网络、换钥和 Witness 开销在窗口外。最新正文已明确样本分组和计时边界。 |
| 七种配置、七种调度 | 重算 49 行与 98 份端点采集。重试实验另外有 28 次执行、14 个配对。 | 延迟工件 README 第 11 行仍提到 42。如果它指早期六配置实验，应注明来源版本；如果指本稿比较，应写 49。 |
| 交替调度的预算比较 | 718 降至 688，少 30 条。30/718 为 4.18%。以 2,048 个机会为分母，交付率从 35.06% 降至 33.59%，按原始数值计算相差 1.46 个百分点。 | 在同一句中标明相对降幅和交付率差值各自的分母。 |
| 存储环境 | 日志所在挂载点由 `findmnt -T` 识别为 ext4。`stat -f` 输出 `ext2/ext3`。 | 复现实验环境写 ext4，并保留两条探测输出。后端调用次数、操作系统 full-sync 调用和物理断电行为各有独立的证据要求。 |

历史稿的同组延迟数字位于第 104 页表 18。当前第 45 页表 18 是原语批量计时。新服务的性能目标以应用提交到持久确认、以及四对独立会话整窗的确认消息数为口径。两套实验应各自引用其对照组和原始证据。[交付计时](https://github.com/billlza/q-periapt/blob/47d74f7f557d3302bc24eea75d3cd50d1624dc9a/paper/continuity/latency.tex) · [调度比较](https://github.com/billlza/q-periapt/blob/47d74f7f557d3302bc24eea75d3cd50d1624dc9a/paper/continuity/matched-opportunities.tex#L168) · [延迟工件说明](https://github.com/billlza/q-periapt/blob/47d74f7f557d3302bc24eea75d3cd50d1624dc9a/paper/continuity/artifacts/latency/README.md)

本次核对运行了 latency、matched、retry 和 reference 四个分析程序、有限界生成器与独立算术检查、符号处置验证器，并检查了 PDF 第 31 和 45 页的实际渲染。委员会或期刊的接受、独立人类评审、外部实验室复验均需其各自的回执。
