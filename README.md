# DSH Console

> DeepSeek Harness 的全局用量统计、多设备汇总与加密备份恢复插件。

[![Release](https://img.shields.io/github/v/release/lengsukq/dsh-vault?display_name=tag)](https://github.com/lengsukq/dsh-vault/releases)
[![CI](https://github.com/lengsukq/dsh-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/lengsukq/dsh-vault/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/lengsukq/dsh-vault)](LICENSE)

包名和插件 ID 是 `dsh-vault`，界面显示名称是 **DSH Console**。本插件在 **设置 → DSH Console** 中提供 Token 用量统计、费用估算、请求明细、多设备同步，以及本机和 WebDAV 备份恢复。

## 功能

- **全局用量统计**：从 DSH 原生 `session/event` 事件中读取提交成功的 `assistant/message`、`assistant/attempt`，记录模型、供应商、输入/缓存/输出/推理 Token、耗时、首 Token 耗时与成功失败状态。
- **请求与费用**：模型排行、请求搜索/分页/详情、小时/日趋势和 CSV/JSON 导出；支持输入、输出、缓存读写单价、峰谷时段、IANA 时区和倍率，按供应商币种展示估算费用。
- **多设备汇总**：每台设备有独立设备 ID 与同步令牌，可增量拉取其他已授权设备的脱敏统计；远程离线后仍保留已同步历史。
- **加密备份与恢复**：一键导出或 WebDAV 上传加密 ZIP；恢复前可预览配置差异，涉及 API 端点变更时要求显式确认，并自动创建本机加密回滚点。
- **可选备份密码**：备份密码可以留空。留空时使用本机随机密钥完成 AES-256-GCM 加密，当前设备恢复时也无需输入密码；需要跨设备迁移时再设置至少 8 位密码。
- **可恢复范围**：模型与供应商配置、默认模型、插件本体和配置、DSH 凭据库中可迁移的静态 API Key。聊天记录、工作区文件、环境变量值、OAuth 登录授权和设备绑定凭据不在备份范围内。
- **零外部运行时依赖**：使用 Node.js 内置 `crypto`、`zlib` 与 `node:sqlite`，无需独立数据库、Redis 或监控进程。

## 安装

### 方式一：DSH Web 插件管理器（推荐）

1. 启动 DSH Web，打开 **设置 → 插件**。
2. 点击 **添加插件 → 安装第三方插件**。
3. 在「包名或地址」中填写：

   ```text
   github:lengsukq/dsh-vault
   ```

   也可以填写仓库地址 `https://github.com/lengsukq/dsh-vault`。
4. 点击「安装」，完成后打开 **设置 → DSH Console**。

### 方式二：命令行一键安装

要求本机可以执行 `dsh` 和 `pnpm`：

```bash
dsh plugin --profile web add github:lengsukq/dsh-vault
```

这会安装并启用组合包；如果 DSH 已经开启 HMR，插件会热加载，否则重启 DSH 即可。使用其他 profile 时，把 `web` 换成对应名称。

固定到指定版本安装：

```bash
dsh plugin --profile web add github:lengsukq/dsh-vault#v0.3.0
```

本地开发目录安装（`link:` 路径改为自己的绝对路径）：

```bash
dsh plugin --profile web add link:/absolute/path/to/dsh-vault
```

### 升级与卸载

推荐在「插件」页面先卸载旧版，再按上面的方式安装新版。命令行等价操作：

```bash
dsh plugin --profile web remove dsh-vault
dsh plugin --profile web add github:lengsukq/dsh-vault
```

## 使用

### 用量与设备

在 **设置 → DSH Console** 中选择「概览」「请求」「定价」「设备」：

- 「概览」默认只统计当前设备；可切换到「所有设备」或勾选任意设备。
- 「设备」中可以查看本机设备 ID / 同步令牌，也可以添加目标 DSH URL、设备 ID 和令牌后立即同步。
- 多设备同步接口为 `GET /api/console/peer/export`，请求需携带 `x-console-peer-token`；浏览器管理接口沿用 DSH Web 的认证，并带本插件的 CSRF 校验。
- 当前版本的「所有设备」指已安装、成功授权并同步的设备，不是自动发现的所有在线 DSH 实例。

多设备同步的注意事项：

- 支持 HTTPS；HTTP 仅允许回环地址或私有 LAN 地址。请优先使用 HTTPS，避免在明文网络上传输同步令牌。
- 如果目标 DSH Web 还有单独的 Bearer 认证，可在设备配置中填入远程访问令牌。
- 同步凭据使用本机 AES-256-GCM 加密后存入 SQLite，主密钥存放在 `~/.dsh/console/peer-token`。
- 只同步设备 ID、模型、Token、时延、费用等统计元数据，不同步聊天正文。

### 本地备份与恢复

1. 打开 **DSH Console → 备份 → 创建备份 → 本地文件**。
2. 「备份密码」和「确认备份密码」可以输入两次至少 8 位的密码；**不需要密码时两项都留空**。
3. 点击「保存本地备份…」并选择 ZIP 存放位置。不支持文件系统保存选择器的浏览器会自动改为下载。
4. 恢复时打开「恢复 → 本地文件」，选择 ZIP 并点击「解密并预览」。有密码的备份输入密码，无密码备份留空。
5. 核对预览中的变更，必要时确认 API 端点变更，再点击「确认恢复」。恢复前会自动创建本机加密回滚点。

**无密码不等于未加密。** 密码留空时，插件会生成随机本机密钥并以 AES-256-GCM 加密，密钥保存在 DSH 凭据库记录 `dsh-vault/local-backup-key` 中。该密钥不会写入 ZIP，也不会进入任何备份：

| 场景 | 填写备份密码 | 恢复范围 |
| --- | --- | --- |
| 当前设备日常备份 | 留空 | 仅持有该本机密钥的当前设备可恢复 |
| 需要拷贝到另一台设备 | 至少 8 位 | 在目标设备输入同一密码后恢复 |
| WebDAV 多设备迁移 | 建议设置 | 仅填密码的备份可跨设备恢复 |

如果当前设备丢失、重装或清空 DSH 凭据库，无密码备份将无法解密。需要可迁移的备份，请设置并妥善保存独立密码；密码遗失同样无法恢复。

### WebDAV

在 **备份 → WebDAV 设置** 中填写地址、目录、账号和应用密码后，可以：

- 加密并上传备份；
- 查看、删除历史版本；
- 选择版本，输入密码后解密并预览恢复；
- 每次上传先 `PUT` 到临时文件，再读回做 SHA-256 校验，最后 `MOVE` 发布，不覆盖历史版本。

WebDAV 默认要求 HTTPS；回环地址或内网 HTTP 需要显式勾选允许。无密码备份也可以上传，但只有持有本机密钥的原设备可以恢复，**跨设备迁移请使用密码备份**。

### 备份内容

- **模型与供应商**：模型列表与顺序、地址、协议、默认模型、推理等级、上下文和重试参数等。
- **插件本体与配置**：本地及第三方插件包文件（排除 `node_modules`、`.git`、符号链接和敏感运行时文件），以及版本、启用状态与配置。
- **可迁移密钥**：DSH 凭据库中已保存的模型/插件 API Key，包括 `source === 'file'` 的引用与 `kind === 'api-key'` 的记录及其归属。
- **排除项**：`dsh-vault` 自身、无密码备份的本机密钥、WebDAV 登录密码、备份密码、环境变量值、OAuth/设备绑定授权、聊天记录、工作区文件、缓存和远程网关配对令牌。

### 安全机制

- 密码模式使用 `scrypt` + AES-256-GCM，元数据通过 AAD 绑定认证；ZIP 内只放非敏感 `manifest.json` 和加密的 `payload.enc`。
- 无密码模式仍然使用 AES-256-GCM，仅把密钥来源改为本机 DSH 凭据库中的随机密钥。
- 恢复前必须解密并查看差异预览；API 端点地址发生变化时需要显式确认。
- 每次恢复前在 `~/.dsh/vault-rollbacks/` 创建加密回滚点，回滚点沿用原备份的密码/本机密钥方式。
- 备份密码、本机密钥和 WebDAV 密码不会随备份迁移。

## 常见问题

**设置里看不到 DSH Console？**  
确认插件已启用（插件页面中包名是 `dsh-vault`），刷新页面或重启 DSH。若从命令行安装，确认 `--profile` 与当前启动的 profile 一致。

**旧版本报 `cannot get property "agentDefaultModel" without inject`？**  
这是旧版本在 DSH 0.3.0-rc.5 下直接读取未注入服务的兼容性问题，已在 v0.3.0 修复。升级或重新安装本插件即可。

**无密码备份换到另一台设备后无法解密？**  
这是预期行为：无密码备份的本机密钥不随 ZIP 迁移。请回到原设备恢复；需要迁移时使用设置过密码的备份重做备份。

**统计里为什么没有价格？**  
费用需要先在「定价」中配置对应模型的单价和币种；不同币种的费用不会直接相加。

## 兼容性与要求

- DSH：`>=0.3.0-rc.1 <0.4.0-0`，当前针对 DSH `0.3.0-rc.5` 验证。
- Node.js：跟随当前 DSH 版本的 Node 要求；插件直接使用 Node 内置 `node:sqlite`，不使用第三方运行时依赖。
- 浏览器：DSH Web 支持的现代浏览器。

## 开发与测试

仓库无需安装依赖即可运行测试：

```bash
git clone https://github.com/lengsukq/dsh-vault.git
cd dsh-vault
node --test test/*.test.js
```

本地打包后安装：

```bash
pnpm pack
dsh plugin --profile web add ./dsh-vault-0.3.0.tgz
```

插件结构：

| 路径 | 作用 |
| --- | --- |
| `index.js` | Host 入口：认证 HTTP 路由、事件收集、插件注入 |
| `vault-service.js` | 备份、恢复、WebDAV、回滚与密钥解析 |
| `profile.js` | DSH 配置和凭证的采集、预览与恢复 |
| `bundles.js` | 插件包本体打包、校验与恢复 |
| `console-metrics.js` | 用量统计、定价、多设备同步和 SQLite 存储 |
| `client.js` | 设置页界面 |
| `crypto.js`、`zip.js`、`webdav.js` | 加密、ZIP 与 WebDAV |
| `test/` | Node 内置测试运行器测试 |

问题反馈：<https://github.com/lengsukq/dsh-vault/issues>

## License

[MIT](LICENSE) © 2026 lengsukq
