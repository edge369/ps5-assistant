# PS5助手（macOS）

一个跑在 macOS 上的 PS5 折腾辅助工具：把 PS5 的 DNS 指向 Mac 后，直接在 PS5「用户指南」里自动运行 [BreadJS/elnino](https://github.com/BreadJS/elnino) 越狱链，并在链跑完后按下手柄 R2，按自定义顺序向 PS5 的 `elfldr`（9021）发送已勾选的 payload ELF。

## 它能做什么

- **DNS 劫持**：本地 DNS 服务（UDP/TCP 53）把 `manuals.playstation.net` 指向本机，PS5 打开「用户指南」即命中本地页面，无需手动输入网址。
- **本地托管 elnino**：内置自签 HTTPS 服务（443），自动生成含 `manuals.playstation.net` SAN 的叶证书（PS5 只接受自签叶证书，证书异常时自动重建），托管 `elnino/` 下的越狱链页面。
- **R2 触发 payload 注入**：页面加载 `r2-loader.js`，监听到手柄 R2（PS5 WebKit 映射为 `keydown F8`，`Gamepad.buttons[7]` 兜底）后 POST `/r2-trigger`，Mac 按排序向 PS5 `elfldr`（端口 9021）投递**已勾选**的 payload，相邻间隔默认 10 秒。
- **默认 payload 管理**：带 SHA-256 固定校验；每项可勾选 / 取消勾选（批量发送与 R2 只发勾选项，默认全选）；支持拖拽 / 上下移动排序、导入自定义 ELF、导出单项 / 已勾选 / 全部；「校验 / 更新」查询 GitHub Releases，有新版本时弹窗确认后下载替换，缓存文件名会随最新版本号变化，更新完成后还会询问是否导出刚更新的 payload。
- **仅发送 Payload 模式**：不启动本地 DNS / HTTPS 服务，直接把 payload 发到 PS5:9021；适合 PS5 已通过离线 autoloader（如 [eymenhuda/elnino-autoloader](https://github.com/eymenhuda/elnino-autoloader)）完成注入的场景。
- **规则探测与同步**：内置探针，可探测公共 DNS 对索尼各服务的解析行为，自动归纳为「重定向 / 阻断 / 放行」规则并热重载。
- **原生 App 外壳**：服务的启动 / 停止跟随 App 生命周期（免密 launchd + sudoers，首次需 Touch ID 授权；打开 App 即启动、退出即停止）；自动检查并修复 macOS 应用防火墙对 `elnino-dns` 的入站放行（二进制哈希变化时自动重新放行）。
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

产物会生成在仓库根目录：`PS5助手.app`（adhoc 签名）、`PS5助手-1.0.3.dmg` 和命令行工具 `elnino-dns`。

## 使用

1. 打开 `PS5助手.app`，按提示用 Touch ID 授权启动服务。
2. 在 App 的「PS5 设置」里确认 Mac 的局域网 IP（自动检测）与 PS5 的 IP；PS5 需与 Mac 在同一局域网。
3. 在 PS5 进入 **设置 → 网络 → 设定互联网连接 → 编辑连接 → DNS 设置**，主 DNS 填 Mac 的局域网 IP（副 DNS 留空）。
4. 打开 PS5 的「用户指南」——页面会自动加载并开始跑 elnino 越狱链，界面右侧日志实时显示进度。
5. 越狱链跑完后，按手柄 **R2**（或在 App 里点某个 payload 的「发送」/「发送勾选的 Payload」），Mac 会按当前列表顺序把已勾选的 payload 发到 PS5:9021。
6. 如果 PS5 走的是离线 autoloader 注入，可在 App 顶部把模式切到「仅发送 Payload」，跳过本地服务直接发送。

> 首次运行或更换网络后，如果 PS5 提示「无法连接服务器」，多为 PS5 的 DNS 缓存未刷新：在 PS5 网络设置里重新断开再连接一次即可。

### 默认 payload（按发送顺序）

所有 payload 都经 PS5 `elfldr`（9021）发送；`ElKerninoStuff`（kstuff）必须先于 OnionHEN 发送——OnionHEN 自身不加载 kstuff，启动时会用 `mprotect` 探测内核是否已可写可执行，未就绪则等待后退出；OnionHEN 启动后还会把私有 elfldr 推送到 9020。

| # | 名称 | 版本 | 来源 |
|---|---|---|---|
| 1 | ElKerninoStuff（kstuff） | v0.2.0 | [Fenix46/kstuff-ng-14.xx](https://github.com/Fenix46/kstuff-ng-14.xx) |
| 2 | OnionHEN | v1.1.0 | [aydencharles/onionHEN](https://github.com/aydencharles/onionHEN) |
| 3 | AIO-Activator | v2.2.0-14.xx | [KacperFR/Kacpers-PS5-Account-Activator](https://github.com/KacperFR/Kacpers-PS5-Account-Activator) |
| 4 | web-file-mgr | v1.19 | [owendswang/ps5-web-file-manager](https://github.com/owendswang/ps5-web-file-manager) |
| 5 | Payload Manager | v0.6.7 | [itsPLK/ps5-payload-manager](https://github.com/itsPLK/ps5-payload-manager) |
| 6 | ShadowMount+ | 1.17beta13b | [drakmor/ShadowMountPlus](https://github.com/drakmor/ShadowMountPlus) |
| 7 | nanoDNS（PS5 版） | 0.4a | [drakmor/nanoDNS](https://github.com/drakmor/nanoDNS) |
| 8 | ftpsrv | v0.23 | [ps5-payload-dev/ftpsrv](https://github.com/ps5-payload-dev/ftpsrv) |
| 9 | PS5Upload | v14.0.26 | [phantomptr/ps5upload](https://github.com/phantomptr/ps5upload) |
| 10 | ElNinoAutoloader | v1.0.8 | [eymenhuda/elnino-autoloader](https://github.com/eymenhuda/elnino-autoloader) |

相邻 payload 之间默认等待 **10 秒**。web-file-mgr 默认监听 8888（被占用则顺延 8889+，浏览器打开 `http://<PS5-IP>:8888/`）；nanoDNS 是极简 DNS 代理（默认 `bind=127.0.0.1`，配置文件 `/data/nanodns/nanodns.ini`，局域网访问需改为 `0.0.0.0`）；PS5Upload 使用 9120（AVA1 传输）/ 9180（本机网页）；ElNinoAutoloader 是离线越狱交接用的安装器，默认不勾选，避免混入常规批量发送。CheatRunner 在 14.x + elnino 链上无法绑定 9999（上游 issue #63），已从默认清单移除。

每个默认项都在代码中固定了 GitHub Release 直链与 SHA-256。缓存命中仍会校验哈希，不匹配自动重下；点「校验 / 更新」会先用 GitHub API 对比最新版本，有新版本时弹窗确认后才下载替换。更新后的缓存文件会改名为带最新版本号的名字，并同步排序与勾选记录。

### 数据目录

App 运行时数据位于 `~/Library/Application Support/PS5助手/`：

| 路径 | 用途 |
|---|---|
| `elnino/` | 从 App 包内释放出来的托管站点（首次启动自动部署，含证书与 payload 缓存） |
| `rules.json` | 当前 DNS 规则及更新时间 |
| `payload-order.json` | payload 发送顺序 |
| `payload-selection.json` | 勾选状态（记录未勾选的文件名，新导入默认勾选） |
| `payload-meta.json` | 已更新 payload 的版本、哈希与当前文件名记录 |
| `ps5-ip.txt` | PS5 的 IP |
| `firewall-allow.txt` | 上次自动放行防火墙时 `elnino-dns` 的路径与哈希 |
| `control.json` | 本机控制通道端口与令牌 |
| `elnino-dns.log` | 完整服务日志 |

### 命令行（`elnino-dns`）

App 内部调用的就是同一个二进制，也可以单独使用：

```bash
elnino-dns probe [--server 151.80.59.238] [--apply]   # 探测 DNS 并归纳规则
elnino-dns payloads [--root <path>]                   # 列出缓存 payload、版本与 SHA-256 校验状态
elnino-dns fetch [--root <path>] [--force]            # 下载/校验/补全默认 payload
elnino-dns check-updates [--root <path>]              # 查询默认 payload 是否有新版本
elnino-dns update --filename <文件名> --url <URL> --version <tag> [--asset <名称>] [--sha256 <hash>]  # 下载并替换单个 payload
elnino-dns send <id|文件名> [--ps5 <ip>]               # 发送单个 payload 到 :9021
elnino-dns send-all [--ps5 <ip>]                      # 按顺序发送已勾选的 payload
elnino-dns serve --root ./elnino [--host <ip>]        # 启动 DNS + HTTPS 服务（需 root）
```

## 常见问题

- **PS5 打开用户指南提示「无法连接服务器」**：先确认 App 服务在运行、Mac IP 与 PS5 主 DNS 一致；若刚重新打包过 App，macOS 应用防火墙的放行记录会因二进制哈希变化而失效（App 会自动检测并重新放行，也可在 App 日志里确认 `✓ 已自动放行防火墙入站`）。日志里出现 `NWError -9831` 说明证书被拒（需自签叶证书），App 会自动重建；`-9858` 多为临时钥匙串失效，重启 App 即可。
- **OnionHEN 起不来**：确认先发送了 ElKerninoStuff（kstuff），且 PS5 的 127.0.0.1:9021 有 elfldr 在运行（elnino 自带）；OnionHEN 最多等待 30 秒探测内核可写可执行。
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
