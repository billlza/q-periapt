# Q-Periapt 0.2.1 公开版本核验

2026 年 12 月 5 日，Rust SDK `q-periapt-sdk` 已公开发布 0.2.1，状态为未撤回。crates.io 记录的发布时间是 00:55:26 UTC，Rust 官方 Git 索引提交时间是 00:55:27 UTC。[crates.io 版本 API](https://crates.io/api/v1/crates/q-periapt-sdk/0.2.1) · [Rust 索引提交](https://github.com/rust-lang/crates.io-index/commit/eb7c8e53705a85416ea14981c0129644cac686f1)

| 入口 | 本次直接观察 |
| --- | --- |
| crates.io | 0.2.1 可匿名下载，SDK 归档 SHA-256 为 `ce121fb4292382db8dec90716ddd859314d18830f356193c21471d82f046696d`。本次还核对了同批全部 12 个 crate 的归档和官方稀疏索引。 |
| Rust Git 索引 | 固定到上述发布提交后，索引有 `vers=0.2.1`、`yanked=false`，校验和与下载字节一致。 |
| docs.rs | 版本页标题为 `q-periapt-sdk 0.2.1 - Docs.rs`，该版本的 Rust API 文档也可打开。 |
| lib.rs | 本次读取的 SDK 主页面在版本表的 `softwareVersion` 字段中列出 0.2.0。 |

空 Cargo 缓存和全新工程中的 `cargo info --registry crates-io q-periapt-sdk@0.2.1` 返回 `version: 0.2.1`。依赖 `q-periapt-sdk = "=0.2.1"` 可成功生成锁文件，实际下载字节的 SHA-256 与注册表一致。[固定版本的官方索引文件](https://raw.githubusercontent.com/rust-lang/crates.io-index/eb7c8e53705a85416ea14981c0129644cac686f1/q-/pe/q-periapt-sdk) · [docs.rs 版本页](https://docs.rs/crate/q-periapt-sdk/0.2.1) · [lib.rs 包页](https://lib.rs/crates/q-periapt-sdk)

lib.rs 独立版本历史页面的请求超时。表中的结论来自成功返回的包主页面。

GitHub Latest 指向 `v0.2.1`。Apple Release 有 5 个附件，平台 Release 有 62 个附件。本次匿名下载的两份 SHA256SUMS 均与 GitHub 记录吻合。本次读取的 main 首页 README 仍标示 0.2.0。原版安装指南的 Maintenance package selection 表给出了 0.2.1 的入口。[Apple Release](https://github.com/billlza/q-periapt/releases/tag/v0.2.1) · [平台 Release](https://github.com/billlza/q-periapt/releases/tag/abi2-platforms-v0.2.1) · [0.2.1 安装指南](https://github.com/billlza/q-periapt/blob/v0.2.1/docs/SDK_GETTING_STARTED.md#maintenance-package-selection)
