# lan-sync

LAN Sync Protocol 通用 Rust crate。实现局域网设备发现、SPAKE2 配对、会话认证、AES-256-GCM Envelope、同步引擎与文件分块传输的核心逻辑。

应用只需实现 `ContentProvider`、`ContentReceiver`、`FileProvider`、`FileReceiver` 四组业务接口，以及存储 trait；协议层不依赖具体业务表结构。

MusicPlayer 集成说明见仓库根目录 [`docs/lan-sync-integration.md`](../docs/lan-sync-integration.md)。

## 模块

| 模块 | 职责 |
| --- | --- |
| `types` / `api` | 协议数据类型与 HTTP JSON 请求响应 |
| `crypto` | 身份密钥、Envelope、会话/配对密钥派生、分块 AEAD、重放窗口 |
| `pairing` | 验证码、SPAKE2、配对状态机 |
| `auth` | 设备认证与会话管理 |
| `node` | 业务内容与文件接口 trait |
| `store` | 同步状态、设备、变更日志等存储抽象 |
| `sync` | 变更日志、Outbox、快照、同步引擎 |
| `file_transfer` | 文件传输密钥与分块加解密 |
| `discovery` | mDNS TXT 与服务器候选过滤 |
| `runtime`（feature） | HTTPS 服务/客户端、mDNS 注册/浏览、身份持久化 |
| `ffi`（feature） | C ABI（`include/lan_sync.h`），供 C++ / 鸿蒙 NAPI |

## Features

```bash
# 仅协议核心
cargo test

# 桌面 / 鸿蒙嵌入：运行时 + C ABI
cargo build --release --features ffi
# 或
../tools/build_lan_sync.sh
```

## 快速开始

```rust
use lan_sync::crypto::identity::DeviceIdentity;
use lan_sync::constants::PROTOCOL_VERSION;

let identity = DeviceIdentity::generate();
assert_eq!(PROTOCOL_VERSION, 1);
```

详见 `docs/lan-sync-protocol.md`。
