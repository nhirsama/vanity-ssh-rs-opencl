# vanity-ssh-rs（中文说明）

这是一个基于上游项目 `https://github.com/mogottsch/vanity-ssh-rs` 的 **OpenCL 魔改版本**，重点是增强 GPU（OpenCL）搜索路径，并保持源项目风格的 pattern 匹配能力。

English README: [README.md](README.md)

## 项目用途

生成 Ed25519 SSH 密钥对，并按 pattern 匹配公钥 payload：

- 普通文本：后缀匹配
- `/regex/`：正则匹配
- 多 pattern：任意一个命中即可

## 与上游项目关系

- 上游项目：`mogottsch/vanity-ssh-rs`
- 本仓库定位：在上游思路上做 OpenCL 强化和工程化改造
- 当前默认后端：`opencl`（显卡优先，必要时自动回退 CPU）

## 安装与构建

安装：

```bash
cargo install vanity-ssh-rs
```

本地构建：

```bash
cargo build --release
```

## 如何使用

最常用（默认 OpenCL）：

```bash
vanity-ssh-rs nhir
```

多个 pattern（任意命中即可）：

```bash
vanity-ssh-rs nhir yee woo
```

regex 匹配：

```bash
vanity-ssh-rs "/(?i)nhir$/"
```

强制 CPU：

```bash
vanity-ssh-rs nhir --backend cpu --threads 8
```

命令参数：

- `<PATTERN>...`：一个或多个匹配模式
- `--threads <N>`：CPU 线程数（默认物理核心数）
- `--ntfy <topic>`：命中后发送 ntfy.sh 通知
- `--backend <cpu|opencl>`：搜索后端（默认 `opencl`）

## 搜索过程中的表现形式

搜索中会持续刷新进度行，和上游常见体验对齐，重点信息包括：

- 已运行时间（Elapsed）
- 尝试次数（attempts）
- 当前速率（keys/s）
- 预计耗时（est.）

示例：

```text
Elapsed: 12s | attempts=2,097,152 | rate=173412 keys/s | est. 2m 35s
```

## 输出文件

匹配成功后会写入 `out/`：

- `out/pattern_<规范化pattern>_<时间戳>`
- `out/pattern_<规范化pattern>_<时间戳>.pub`

Unix 下会自动设置更安全的权限：

- 目录 `out/`：`700`
- 私钥文件：`600`

## OpenCL 调优参数

可通过环境变量调优：

- `VANITY_OPENCL_BATCH`（默认 `1048576`，最小 `131072`）
- `VANITY_OPENCL_KEYS_PER_THREAD`（默认 `4`）
- `VANITY_OPENCL_LWS`（可选，本地工作组大小，需整除全局大小）

示例：

```bash
VANITY_OPENCL_BATCH=2097152 VANITY_OPENCL_KEYS_PER_THREAD=8 vanity-ssh-rs nhir
```

OpenCL 快速路径说明：

- 当前 GPU 内核仅加速“单个普通 base64 后缀，长度 `1..=6`”的搜索。
- 如果是 regex、多 pattern、或超过 6 位后缀，会自动回退到 CPU，但匹配语义保持源项目风格。

## 开发与检查

```bash
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
```

更多文档：

- [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

## 安全说明

- 请保护好私钥，不要把 `out/` 提交到 git。
- 建议在生产使用前校验生成结果（`ssh-keygen -y -f <private_key>`）。
- 生成长期凭证时请使用可信环境。

漏洞上报策略见 [SECURITY.md](SECURITY.md)。

## 贡献

欢迎贡献。贡献方式见 [CONTRIBUTING.md](CONTRIBUTING.md)。
