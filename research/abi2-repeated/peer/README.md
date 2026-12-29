# 同一接收方连续发送的 C 与宿主 JVM 对照

## 适用范围

仅在上层协议允许复用接收公钥的场景下使用。两侧分别创建独立 Runtime，接收方生成两把不同密钥。发送方读取其公开编码，创建 Runtime、生成密钥及获取公钥均在计时外。内层每条消息调用公开封装接口，接收方解封装、双方导出并核对 32 B 结果、清零导出的副本并关闭两个临时句柄。每次进程结束前关闭两把密钥及两个 Runtime。计时不含这些长期对象的销毁，也不包含网络传输、应用队列或虚拟机启动。

编译特性决定处理方式，消费者程序使用相同的 C ABI 或 Java API。每个提供方准备四份来自同一产品源码的动态库，每次只替换 FFI 动态库。脚本核验每一进程实际加载路径及构建前后的摘要。C 可执行文件、JNI 动态库和 Java 类在一次研究中分别只编译一次。测试代码不会打印密钥、密文、策略或导出的秘密。

| 名称 | 编译条件 | 用途 |
|---|---|---|
| direct | 普通 FFI 构建 | 实际调用基线 |
| enabled | 仅额外开启 q-periapt-sdk/prepared-peer | 区分 SDK 依赖和直接路径的变化 |
| basic | 额外开启 repeated-peer | 复用接收方准备 |
| compact | 额外开启 repeated-peer-compact | 比较更多公开预计算的边际收益 |

AWS-LC 条件在四个角色上全部开启 aws-lc-sdk。对比始终固定提供方。Linux x86-64 的直接路径可能因开启依赖而改变，应同时查看 enabled 和 direct 的对照。

## 两种计时模式

- rotate 每批固定发送 n 条消息，批间在 A、B 两把接收密钥之间轮换。计时前用 B 预热一批，正式计时从 A 开始。使用单槽缓存时每批都要支付第一次准备以及旧条目替换的开销。n=1 测量持续不命中。每个 n 计量 ceil(128/n) 批。
- steady 在已用 B 预热后，连续向 B 发送 256 条消息。衡量稳定命中，不含首次准备。其 messages 字段为 1，batches 字段为 256。
- 每个进程先做 128 批各 2 条交替预热，之后交替采用正序或逆序逐个测试批长。计时上下文固定为 32 B。C 使用 macOS CLOCK_UPTIME_RAW 或 Linux CLOCK_MONOTONIC，JVM 使用 System.nanoTime。每进程共 1,814 条正式往返，不逐消息采集尾延迟。原始纳秒为一段内全部批次的合计。
- 每个配对块、提供方和语言各启用 8 个独立进程，四种构建各一次正序、一次逆序。初始排列经 4 次轮换后每个角色在每个位置次数相同。先按每个进程将总耗时转换成每条往返微秒，再在块内对同一个角色的两次观测取均值。分别报告各方块中位数和逐块百分比节省的中位数。正值表示更快。区间按配对块重采样 10,000 次，未做多重比较校正。小于零的结果是回退。
- 独立冒烟使用 C 与 JVM 的 0、32、64、65、65,536 B 上下文，检查消息双方结果一致、相邻密文不同、复用输入缓冲区与运行时关停。JVM 冒烟开启 -Xcheck:jni，正式计时关闭该选项。JVM 结果限 JDK 宿主环境。

## 使用方式

在新工作目录按 libs/default/{direct,enabled,basic,compact} 和可选的 libs/aws/{direct,enabled,basic,compact} 放置 libq_periapt_ffi_abi2.dylib 或 libq_periapt_ffi_abi2.so，也支持打包名称 libq_periapt_ffi.2.dylib 或 libq_periapt_ffi.so.2。macOS 建议沿用打包时的安装名称 @rpath/libq_periapt_ffi.2.dylib，Linux 建议沿用 SONAME libq_periapt_ffi.so.2。需 JDK 21、C 编译器和 Python 3.10+，无需 Python 第三方依赖。先使用以下命令构建消费者和运行冒烟，再启动单线程序列。若没有 AWS-LC 构建，去掉最后的 aws 参数。

```sh
bash scripts/build.sh /path/to/source libs bench default aws
python3 -IB scripts/measure.py run bench 12
python3 -IB scripts/measure.py replay bench/results >bench/results/summary.csv
```

复算既有结果只需执行以下命令。复算检查角色分配、加载路径、样本数和配对顺序，不调用编译器或 SDK。原始表是 results/samples.csv，实际加载结果在 results/loads.csv，二进制摘要和体积见 results/inputs.csv。

```sh
python3 -IB scripts/measure.py replay results | diff -u results/summary.csv -
```
