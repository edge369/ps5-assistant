# PS5助手（macOS）

一个跑在 macOS 上的 PS5 折腾辅助工具：把 PS5 的 DNS 指向 Mac 后，直接在 PS5「用户指南」里自动运行 [BreadJS/elnino](https://github.com/BreadJS/elnino) 越狱链，并在链跑完后按下手柄 R2，按自定义顺序向 PS5 发送 payload ELF。

## 它能做什么

- **DNS 劫持**：本地 DNS 服务（UDP/TCP 53）把 `manuals.playstation.net` 指向本机，PS5 打开「用户指南」即命中本地页面，无需手动输入网址。
- **本地托管 elnino**：内置自签 HTTPS 服务（443），自动生成含 `manuals.playstation.net` SAN 的证书，托管 `elnino/` 下的越狱链页面。
- **R2 触发 payload 注入**：页面加载 `r2-loader.js`，监听到手柄 R2（PS5 WebKit 映射为 `keydown F8`，`Gamepad.buttons[7]` 兜底）后 POST `/r2-trigger`，Mac 按配置顺序投递缓存中的 payload：一般 payload 发给 PS5 的 `elfldr`（端口 9021），ElKerninoStuff（kstuff）经 nexHEN 的 FTP（端口 2121）上传到 `/data/nexHEN/assets/services/kstuff.elf`，相邻间隔默认 10 秒。
- **默认 payload 管理**：带 SHA-256 固定校验、「校验 / 更新」（查询 GitHub Releases 最新版本，有新版本时弹窗确认后下载替换），支持导入自定义 ELF 与拖拽式排序。
- **规则探测与同步**：内置探针，可探测公共 DNS 对索尼各服务的解析行为，自动归纳为「重定向 / 阻断 / 放行」规则并热重载。
- **原生 App 外壳**：Touch ID 授权启动/停止服务，App 生命周期内自动启停（父进程看门狗）；自动检查并修复 macOS 应用防火墙对 `elnino-dns` 的入站放行（二进制哈希变化时自动重新放行）。
- **实时日志**：界面内左右分栏显示规则、payload 列表与完整日志（操作日志 / 服务输出可切换、自动跟随、常显滚动条）。

## 目录结构

```
.
├── PS5助手/                     # Swift 源码（App 外壳 + 命令行工具）
│   ├── App/main.swift           # SwiftUI 界面与进程/防火墙/更新管理
│   ├── Sources/PS5助手/         # CLI：DNS、HTTPS、规则、探针、payload、R2 触发
│   ├── Package.swift
│   └── build-app.sh             # 一键编译打包 App 与 dmg
└── elnino/                      # BreadJS/elnino 的本地修改版（见下方说明）
    ├── index.html               # 本地托管版：加载失败不再回退到 GitHub Pages
    ├── src/main.js              # 增加脚本加载重试、beacon 进度回传、重试上限
    ├── src/r2-loader.js         # 新增：R2 按键检测 → POST /r2-trigger
    └── ...
```

> `elnino/` 是 [BreadJS/elnino](https://github.com/BreadJS/elnino)（GPLv3）的修改副本，仅做了本地托管与 R2 触发相关的少量改动，完整许可证见 `elnino/LICENSE`。elfldr 及越狱链本身的版权归原作者 BreadJS、Ascend、GK1899 所有。

## 环境要求

- macOS 13 及以上（Apple Silicon / arm64）
- Xcode 命令行工具（`swift` / `swiftc`）
- `openssl`（首次启动生成自签证书用，Homebrew 版本 `/opt/homebrew/bin/openssl` 优先，其次系统自带）
- `sudo` 权限（监听 53/443 端口需要 root；若系统已配置 Touch ID 授权，App 会直接走指纹验证）

## 构建

```bash
cd PS5助手
./build-app.sh
```

产物会生成在仓库根目录：`PS5助手.app`（adhoc 签名）、`PS5助手-1.0.0.dmg` 和命令行工具 `elnino-dns`。

## 使用

1. 打开 `PS5助手.app`，按提示用 Touch ID 授权启动服务。
2. 在 App 的「PS5 设置」里确认 Mac 的局域网 IP（自动检测）与 PS5 的 IP；PS5 需与 Mac 在同一局域网。
3. 在 PS5 进入 **设置 → 网络 → 设定互联网连接 → 编辑连接 → DNS 设置**，主 DNS 填 Mac 的局域网 IP（副 DNS 留空）。
4. 打开 PS5 的「用户指南」——页面会自动加载并开始跑 elnino 越狱链，界面右侧日志实时显示进度。
5. 越狱链跑完后，按手柄 **R2**（或在 App 里点某个 payload 的「发送」/「按当前顺序全部发送」），Mac 会按当前列表顺序投递 payload（kstuff 自动走 FTP 上传）。

> 首次运行或更换网络后，如果 PS5 提示「无法连接服务器」，多为 PS5 的 DNS 缓存未刷新：在 PS5 网络设置里重新断开再连接一次即可。

### 默认 payload（按发送顺序）

| # | 名称 | 版本 | 来源 | 投递方式 |
|---|---|---|---|---|
| 1 | nexHEN | v1.50 | [ItsJokerZz/nexHEN](https://github.com/ItsJokerZz/nexHEN) | elfldr :9021 |
| 2 | web-file-mgr | v1.18 | [owendswang/ps5-web-file-manager](https://github.com/owendswang/ps5-web-file-manager) | elfldr :9021 |
| 3 | ElKerninoStuff（kstuff） | v0.1.3（Fenix46/kstuff-ng-14.23） | [Fenix46/kstuff-ng-14.23](https://github.com/Fenix46/kstuff-ng-14.23) | **FTP :2121 上传到 `/data/nexHEN/assets/services/kstuff.elf`** |
| 4 | Payload Manager | v0.6.6 | [itsPLK/ps5-payload-manager](https://github.com/itsPLK/ps5-payload-manager) | elfldr :9021 |
| 5 | ShadowMount+ | 1.17beta13b | [drakmor/ShadowMountPlus](https://github.com/drakmor/ShadowMountPlus) | elfldr :9021 |
| 6 | nanoDNS（PS5 版） | 0.4a | [drakmor/nanoDNS](https://github.com/drakmor/nanoDNS) | elfldr :9021 |
| 7 | ftpsrv | v0.23 | [ps5-payload-dev/ftpsrv](https://github.com/ps5-payload-dev/ftpsrv) | elfldr :9021 |

相邻 payload 之间默认等待 **10 秒**（`R2Trigger.defaultInterval`）。nexHEN 先启动，提供 FTP（2121）与 elfldr（9021）；随后发送 web-file-mgr；接着把 ElKerninoStuff **经 nexHEN 的 FTP 上传**到 `/data/nexHEN/assets/services/kstuff.elf`（nexHEN 下次启动会优先加载这个自定义 kstuff，替代内置 kstuff-ng），之后再按顺序发送其余 payload。`ElKerninoStuff` 不再发送给 elfldr（14.42 实测直接经 elfldr 加载 kstuff 后，后续 payload 会失效甚至引发内核 panic）。web-file-mgr 默认监听 8888（被占用则顺延 8889+，浏览器打开 `http://<PS5-IP>:8888/`）。nanoDNS 是极简 DNS 代理（默认 `bind=127.0.0.1`，配置文件 `/data/nanodns/nanodns.ini`，局域网访问需改为 `0.0.0.0`），选 PS5 版资产 `nanodns.elf`。CheatRunner 在 14.x + elnino 链上无法绑定 9999（上游 issue #63），已从默认清单移除。

每个默认项都在代码中固定了 GitHub Release 直链与 SHA-256。缓存命中仍会校验哈希，不匹配自动重下；点「校验 / 更新」会先用 GitHub API 对比最新版本，有新版本时弹窗确认后才下载替换。

### 数据目录

App 运行时数据位于 `~/Library/Application Support/PS5助手/`：

| 路径 | 用途 |
|---|---|
| `elnino/` | 从 App 包内释放出来的托管站点（首次启动自动部署，含证书与 payload 缓存） |
| `rules.json` | 当前 DNS 规则及更新时间 |
| `payload-order.json` | payload 发送顺序 |
| `payload-meta.json` | 已更新 payload 的版本与哈希记录 |
| `ps5-ip.txt` | PS5 的 IP |
| `firewall-allow.txt` | 上次自动放行防火墙时 `elnino-dns` 的路径与哈希 |
| `control.json` | 本机控制通道端口与令牌 |
| `elnino-dns.log` | 完整服务日志 |

### 命令行（`elnino-dns`）

App 内部调用的就是同一个二进制，也可以单独使用：

```bash
elnino-dns probe [--server 151.80.59.238] [--apply]   # 探测 DNS 并归纳规则
elnino-dns payloads [--root <path>]                   # 列出缓存 payload 及 SHA-256 校验状态
elnino-dns fetch [--root <path>] [--force]            # 下载/校验/补全默认 payload
elnino-dns check-updates [--root <path>]              # 查询默认 payload 是否有新版本
elnino-dns send <id|文件名> [--ps5 <ip>]               # 发送单个 payload（kstuff 自动走 FTP 上传，其余发 :9021）
elnino-dns send-all [--ps5 <ip>]                      # 按顺序发送全部
sudo elnino-dns serve --root ./elnino [--host <ip>]   # 启动 DNS + HTTPS 服务
```

## 常见问题

- **PS5 打开用户指南提示「无法连接服务器」**：先确认 App 服务在运行、Mac IP 与 PS5 主 DNS 一致；若刚重新打包过 App，macOS 应用防火墙的放行记录会因二进制哈希变化而失效（App 会自动检测并重新放行，也可在 App 日志里确认 `✓ 已自动放行防火墙入站`）。
- **kstuff 自定义上传失败**：确认 nexHEN 已启动且 FTP 2121 开放；若端口不通，说明 nexHEN 未成功加载。上传后的自定义 kstuff 在 nexHEN **下一次启动**时才会被优先使用。
- **web-file-mgr 打不开**：它默认监听 8888（被占用会顺延到 8889 及以上），以 PS5 启动通知里显示的端口为准。
- **nanoDNS 未生效**：默认配置 `bind=127.0.0.1`，只监听 PS5 本机回环，局域网从外部探测 53 不通属正常；需全局接管时编辑 `/data/nanodns/nanodns.ini` 改为 `0.0.0.0`。
- **Mac 端口被占用**：53/443 需要 root 且不能被其它 DNS/Web 服务占用。

## 免责声明

本项目仅用于个人学习、研究与在自有设备上的互操作性实验。使用前请自行确认所在地区法律法规与设备保修政策，因使用本工具造成的任何后果由使用者自行承担。

## 许可证

- `PS5助手/` 下的代码采用 [MIT](PS5助手/LICENSE) 许可证。
- `elnino/` 为 [BreadJS/elnino](https://github.com/BreadJS/elnino) 的修改版，继续适用 GPLv3，见 [elnino/LICENSE](elnino/LICENSE)。

## 致谢

- [BreadJS/elnino](https://github.com/BreadJS/elnino) — PS5 WebKit 越狱链
- [EchoStretch/kstuff-ng](https://github.com/EchoStretch/kstuff-ng)、[Fenix46/kstuff-ng-14.23](https://github.com/Fenix46/kstuff-ng-14.23) — kstuff
- 各 payload 作者：ItsJokerZz、itsPLK、drakmor、owendswang、ps5-payload-dev
