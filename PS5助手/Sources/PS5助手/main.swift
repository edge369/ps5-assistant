import Foundation
import Darwin

func detectLANIP() -> String? {
    var ifaddr: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return nil }
    defer { freeifaddrs(ifaddr) }
    var preferred: String?
    var fallback: String?
    var ptr = first
    while true {
        let iface = ptr.pointee
        if let addr = iface.ifa_addr, addr.pointee.sa_family == sa_family_t(AF_INET),
           let name = String(validatingUTF8: iface.ifa_name) {
            var sin = sockaddr_in()
            memcpy(&sin, addr, MemoryLayout<sockaddr_in>.size)
            if let ip = inet_ntoa(sin.sin_addr).map({ String(cString: $0) }), ip != "127.0.0.1" {
                if name == "en0" { preferred = ip; break }
                if fallback == nil { fallback = ip }
            }
        }
        guard let next = iface.ifa_next else { break }
        ptr = next
    }
    return preferred ?? fallback
}

func usage() {
    print("""
    elnino-dns — PS5 DNS 劫持 + 本地 elnino 托管（Swift）

    用法:
      elnino-dns probe [--server 151.80.59.238] [--apply]
          探测该 DNS 对索尼各服务的解析；加 --apply 自动归纳并更新本地规则

      elnino-dns payloads [--root <path>]
          查看本地 payload 缓存清单（ElKerninoStuff / OnionHEN / AIO-Activator / web-file-mgr / Payload Manager / ShadowMount+ / nanoDNS / ftpsrv / PS5Upload / ElNinoAutoloader）

      elnino-dns fetch [--root <path>] [--force]
          下载默认 payload 到 <root>/payloads-cache/（SHA-256 校验，命中缓存也会校验）

      elnino-dns check-updates [--root <path>]
          查询 GitHub 最新 release，汇报哪些默认 payload 有新版本（tab 分隔输出）

      elnino-dns update --filename <本地文件名> --url <资产URL> --version <tag> [--asset <资产名>] [--sha256 <hash>]
          下载新版本资产，校验 SHA-256 后写入缓存并记录版本

      elnino-dns send <id|文件名> [--ps5 <ip>] [--root <path>]
          向 PS5 elfldr (9021) 发送缓存中的 ELF（id 或导入的 .elf 文件名）

      elnino-dns send-all [--ps5 <ip>] [--root <path>]
          按软件排序一次性发送已勾选的缓存 ELF（在 PS5助手 App 列表里勾选，默认全选）

      elnino-dns serve [选项]
          启动 DNS 拦截与 HTTPS 静态服务，PS5 设置 DNS 为 Mac IP 后
          点「用户指南」即可自动运行 elnino，无需手输网址

    选项:
      --root <path>         elnino 仓库目录（默认 ./elnino 或当前目录）
      --host <ip>           返回给 PS5 的本地 IP（默认自动检测 Mac 局域网 IP）
      --ps5 <ip>            send 目标 PS5 IP（默认 192.168.1.8）
      --rules <path>        规则文件（默认 ~/Library/Application Support/PS5助手/rules.json）
      --control-port <port> 本机控制端口，供 App 停止/重载（默认关闭）
      --control-token <str> 控制通道校验令牌
      --parent-pid <pid>    父进程看门狗，父进程退出时自动停止服务
      --force               fetch 强制重新下载
      --dns-port <port>     DNS 监听端口（默认 53，需 sudo）
      --https-port <port>   HTTPS 监听端口（默认 443，需 sudo）
      --upstream <ip>       非拦截域名上游 DNS（默认 223.5.5.5）
      --block-mode <mode>   zero（0.0.0.0，对齐 151.80.59.238）| nxdomain（对齐 host.js）
      --cert <path>         自签证书 p12 路径（默认 <root>/certs/manuals.playstation.net.p12）
      --log <path>          追加写入查询日志
      --no-https            只跑 DNS，不启动 HTTPS 服务
      -h, --help            显示帮助

    示例:
      elnino-dns probe --apply
      elnino-dns fetch
      elnino-dns send "Payload Manager"
      sudo elnino-dns serve --root ./elnino
    """)
}

func value(for flag: String, in args: [String], index: inout Int) -> String? {
    guard index + 1 < args.count else { return nil }
    index += 1
    return args[index]
}

let argv = Array(CommandLine.arguments.dropFirst())
let command = argv.first ?? "serve"
var args = Array(argv.dropFirst())

let cwd = FileManager.default.currentDirectoryPath
let defaultRoot: String = {
    let cwdURL = URL(fileURLWithPath: cwd)
    let index = cwdURL.appendingPathComponent("index.html")
    let elf = cwdURL.appendingPathComponent("elfldr.elf")
    if FileManager.default.fileExists(atPath: index.path) && FileManager.default.fileExists(atPath: elf.path) {
        return cwd
    }
    return cwdURL.appendingPathComponent("elnino").path
}()

var globalRoot: String?
var scan = 0
while scan < args.count {
    if args[scan] == "--root", scan + 1 < args.count { globalRoot = args[scan + 1]; scan += 2 }
    else { scan += 1 }
}
let resolvedRoot = URL(fileURLWithPath: globalRoot ?? defaultRoot).standardizedFileURL

/// 已更新到新版本但文件名还是旧版本号的缓存，自动改成带最新版本号的名字
func migratePayloadNames() {
    for line in PayloadCatalog.migrateVersionedNames(root: resolvedRoot) {
        print(line)
    }
}

switch command {
case "-h", "--help", "help":
    usage()
    exit(0)

case "probe":
    var server = "151.80.59.238"
    var apply = false
    var rulesURL = RuleStore.defaultPath
    var blockMode = BlockMode.zero
    var i = 0
    while i < args.count {
        switch args[i] {
        case "--server": if let v = value(for: args[i], in: args, index: &i) { server = v }
        case "--rules": if let v = value(for: args[i], in: args, index: &i) { rulesURL = URL(fileURLWithPath: v) }
        case "--block-mode": if let v = value(for: args[i], in: args, index: &i) { blockMode = BlockMode(rawValue: v) ?? .zero }
        case "--apply": apply = true
        case "-h", "--help": usage(); exit(0)
        default: fputs("未知选项: \(args[i])\n", stderr); exit(2)
        }
        i += 1
    }
    if apply {
        exit(Probe.apply(server: server, rulesURL: rulesURL, blockMode: blockMode) ? 0 : 1)
    } else {
        _ = Probe.run(server: server)
        exit(0)
    }

case "payloads":
    migratePayloadNames()
    PayloadCatalog.list(root: resolvedRoot)
    exit(0)

case "fetch":
    migratePayloadNames()
    var force = false
    var i = 0
    while i < args.count {
        if args[i] == "--force" { force = true }
        else if args[i] == "-h" || args[i] == "--help" { usage(); exit(0) }
        i += 1
    }
    let failures = PayloadCatalog.ensure(root: resolvedRoot, force: force)
    exit(failures == 0 ? 0 : 1)

case "check-updates":
    migratePayloadNames()
    PayloadCatalog.checkUpdates(root: resolvedRoot)
    exit(0)

case "update":
    var filename = ""
    var url = ""
    var version = ""
    var asset = ""
    var sha = ""
    var i = 0
    while i < args.count {
        switch args[i] {
        case "--filename": if let v = value(for: args[i], in: args, index: &i) { filename = v }
        case "--url": if let v = value(for: args[i], in: args, index: &i) { url = v }
        case "--version": if let v = value(for: args[i], in: args, index: &i) { version = v }
        case "--asset": if let v = value(for: args[i], in: args, index: &i) { asset = v }
        case "--sha256": if let v = value(for: args[i], in: args, index: &i) { sha = v }
        case "-h", "--help": usage(); exit(0)
        default: break
        }
        i += 1
    }
    migratePayloadNames()
    do {
        try PayloadCatalog.applyUpdate(root: resolvedRoot, filename: filename, url: url, version: version, assetName: asset, sha256: sha)
    } catch {
        fputs("更新失败: \(error.localizedDescription)\n", stderr)
        exit(1)
    }
    exit(0)

case "send":
    let id = args.first { !$0.hasPrefix("--") } ?? ""
    var ps5Host = "192.168.1.8"
    var i = 0
    while i < args.count {
        if args[i] == "--ps5", let v = value(for: args[i], in: args, index: &i) { ps5Host = v }
        else if args[i] == "-h" || args[i] == "--help" { usage(); exit(0) }
        i += 1
    }
    do {
        try PayloadCatalog.send(root: resolvedRoot, id: id, ps5Host: ps5Host)
    } catch {
        fputs("发送失败: \(error.localizedDescription)\n", stderr)
        exit(1)
    }
    exit(0)

case "send-all":
    var ps5Host = R2Trigger.currentPS5IP(root: resolvedRoot)
    var i = 0
    while i < args.count {
        if args[i] == "--ps5", let v = value(for: args[i], in: args, index: &i) { ps5Host = v }
        else if args[i] == "-h" || args[i] == "--help" { usage(); exit(0) }
        i += 1
    }
    migratePayloadNames()
    let files = PayloadCatalog.selectedFiles(root: resolvedRoot)
    if files.isEmpty {
        fputs("没有已勾选的 payload（请在 PS5助手 App 的 Payload 列表里勾选后重试）\n", stderr)
        exit(1)
    }
    for (index, file) in files.enumerated() {
        if index > 0 {
            let (delay, reason) = R2Trigger.delayAfterSending(files[index - 1].lastPathComponent)
            print("⏱ 等待 \(Int(delay)) 秒（\(reason)）…")
            Thread.sleep(forTimeInterval: delay)
        }
        do {
            try PayloadCatalog.deliver(root: resolvedRoot, filename: file.lastPathComponent, ps5Host: ps5Host)
        } catch {
            fputs("发送失败 \(file.lastPathComponent): \(error.localizedDescription)\n", stderr)
        }
    }
    exit(0)

case "serve":
    break

default:
    fputs("未知命令: \(command)\n\n", stderr)
    usage()
    exit(2)
}

var rootPath = globalRoot ?? defaultRoot
var hostIP = detectLANIP() ?? "127.0.0.1"
var dnsPort: UInt16 = 53
var httpsPort: UInt16 = 443
var upstream = "223.5.5.5"
var blockMode = BlockMode.zero
var certPath: String?
var logPath: String?
var rulesURL = RuleStore.defaultPath
var controlPort: UInt16 = 0
var controlToken = ""
var parentPID: Int32 = 0
var enableHTTPS = true

var i = 0
while i < args.count {
    let arg = args[i]
    switch arg {
    case "--root": if let v = value(for: arg, in: args, index: &i) { rootPath = v }
    case "--host": if let v = value(for: arg, in: args, index: &i) { hostIP = v }
    case "--dns-port": if let v = value(for: arg, in: args, index: &i) { dnsPort = UInt16(v) ?? 53 }
    case "--https-port": if let v = value(for: arg, in: args, index: &i) { httpsPort = UInt16(v) ?? 443 }
    case "--upstream": if let v = value(for: arg, in: args, index: &i) { upstream = v }
    case "--block-mode": if let v = value(for: arg, in: args, index: &i) { blockMode = BlockMode(rawValue: v) ?? .zero }
    case "--cert": if let v = value(for: arg, in: args, index: &i) { certPath = v }
    case "--log": if let v = value(for: arg, in: args, index: &i) { logPath = v }
    case "--rules": if let v = value(for: arg, in: args, index: &i) { rulesURL = URL(fileURLWithPath: v) }
    case "--control-port": if let v = value(for: arg, in: args, index: &i) { controlPort = UInt16(v) ?? 0 }
    case "--control-token": if let v = value(for: arg, in: args, index: &i) { controlToken = v }
    case "--parent-pid": if let v = value(for: arg, in: args, index: &i) { parentPID = Int32(v) ?? 0 }
    case "--no-https": enableHTTPS = false
    case "-h", "--help": usage(); exit(0)
    default: fputs("未知选项: \(arg)\n", stderr); usage(); exit(2)
    }
    i += 1
}

let rootURL = URL(fileURLWithPath: rootPath).standardizedFileURL
for required in ["index.html", "elfldr.elf"] {
    if !FileManager.default.fileExists(atPath: rootURL.appendingPathComponent(required).path) {
        fputs("警告: 根目录缺少 \(required): \(rootURL.path)\n", stderr)
    }
}
let cacheFailures = PayloadCatalog.ensure(root: rootURL)
if cacheFailures > 0 {
    fputs("警告: \(cacheFailures) 个 payload 缓存失败（离线时仍可服务已缓存文件）\n", stderr)
}

var ruleSet = RuleStore.load(from: rulesURL) ?? RuleStore.ensureDefault(at: rulesURL)
if ruleSet.blockMode != blockMode.rawValue && command == "serve" {
    // --block-mode 显式指定时覆盖文件中的阻断模式
    if args.contains("--block-mode") {
        ruleSet.blockMode = blockMode.rawValue
        _ = RuleStore.save(ruleSet, to: rulesURL)
    }
}
let rules = ruleSet.engine(localIP: hostIP)
let dns = DNSServer(port: dnsPort, rules: rules, upstream: upstream, logPath: logPath)

func reloadRules() {
    guard let fresh = RuleStore.load(from: rulesURL) else {
        dns.log("规则重载失败: 无法读取 \(rulesURL.path)")
        return
    }
    dns.updateRules(fresh.engine(localIP: hostIP))
    dns.log("规则来源: \(fresh.source)  更新于 \(fresh.updatedAt)")
}

var https: HTTPSServer?
if enableHTTPS {
    do {
        let p12 = try CertGenerator.ensureP12(
            at: certPath.map { URL(fileURLWithPath: $0) } ?? rootURL.appendingPathComponent("certs/manuals.playstation.net.p12"),
            hostIP: hostIP
        )
        let identity = try CertGenerator.identity(fromP12: p12)
        let server = HTTPSServer(root: rootURL, port: httpsPort, identity: identity, log: dns.log) {
            R2Trigger.fire(root: rootURL, log: dns.log)
        }
        try server.start()
        https = server
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 0.8) {
            server.selfCheck()
        }
    } catch {
        fputs("HTTPS 初始化失败: \(error.localizedDescription)\n", stderr)
        exit(1)
    }
}

var control: ControlServer?
var shuttingDown = false
func shutdown(code: Int32 = 0) {
    guard !shuttingDown else { return }
    shuttingDown = true
    dns.log(code == 0 ? "收到退出指令，停止服务" : "启动失败，停止服务")
    control?.stop()
    dns.stop()
    https?.stop()
    exit(code)
}

if controlPort > 0 && !controlToken.isEmpty {
    let ctl = ControlServer(
        port: controlPort,
        token: controlToken,
        onQuit: { shutdown() },
        onReload: reloadRules
    )
    do {
        try ctl.start()
        control = ctl
        dns.log("本机控制通道 127.0.0.1:\(controlPort) 已就绪")
    } catch {
        fputs("控制通道启动失败: \(error.localizedDescription)\n", stderr)
        shutdown()
    }
}

var watchdogSource: DispatchSourceTimer?
if parentPID > 0 {
    let watchdog = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
    watchdog.schedule(deadline: .now() + 2, repeating: 2)
    watchdog.setEventHandler {
        if kill(parentPID, 0) == -1 && errno == ESRCH {
            dns.log("宿主 App (PID \(parentPID)) 已退出，自动停止服务")
            shutdown()
        }
    }
    watchdog.resume()
    watchdogSource = watchdog
}

print("""
──────────────────────────────────────────────────────────────
  PS5 设置 → 网络 → 编辑连接 → 主 DNS: \(hostIP)（副 DNS 留空）
  然后打开「用户指南」即自动运行 elnino，无需手动输入网址
  链跑完后按手柄 R2，将按软件排序发送已勾选的 payload（目标 \(R2Trigger.currentPS5IP(root: rootURL)):9021）
  Payload: https://\(hostIP)/payloads/（ElKerninoStuff / OnionHEN / web-file-mgr / Payload Manager / ShadowMount+ / nanoDNS / ftpsrv / PS5Upload / ElNinoAutoloader / 已导入 ELF）
\(ruleSet.summary())
──────────────────────────────────────────────────────────────
""")

signal(SIGINT, SIG_IGN)
signal(SIGTERM, SIG_IGN)
signal(SIGUSR1, SIG_IGN)
let signalSource = DispatchSource.makeSignalSource(signal: SIGINT, queue: .main)
signalSource.setEventHandler { shutdown() }
signalSource.resume()
let termSource = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
termSource.setEventHandler { shutdown() }
termSource.resume()
let reloadSource = DispatchSource.makeSignalSource(signal: SIGUSR1, queue: .main)
reloadSource.setEventHandler { reloadRules() }
reloadSource.resume()

// 后台常驻（launchd）时可能在开机网络就绪前就启动了：定期重新探测本机局域网 IP，
// 一旦拿到真实 IP 就更新 DNS 劫持目标，避免开机后 hijack 指向 127.0.0.1 导致 PS5 连不上。
if command == "serve" {
    let ipWatchdog = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
    ipWatchdog.schedule(deadline: .now() + 2, repeating: 3)
    ipWatchdog.setEventHandler {
        guard let detected = detectLANIP(), detected != "127.0.0.1", detected != hostIP else { return }
        hostIP = detected
        dns.log("⚠ 本机局域网 IP 变化/就绪: \(detected)（原 \(rules.localIP)）→ 更新 DNS 劫持目标")
        if let fresh = RuleStore.load(from: rulesURL) {
            dns.updateRules(fresh.engine(localIP: hostIP))
        }
    }
    ipWatchdog.resume()
}

do {
    try dns.start()
} catch {
    fputs("DNS 启动失败: \(error.localizedDescription)\n", stderr)
    shutdown(code: 1)
}
