import SwiftUI
import AppKit
import Foundation
import Darwin
import CryptoKit
import UniformTypeIdentifiers

private let appVersion = "1.0.3"

private func shQuote(_ s: String) -> String {
    "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
}

private func appleQuote(_ s: String) -> String {
    s.replacingOccurrences(of: "\\", with: "\\\\")
     .replacingOccurrences(of: "\"", with: "\\\"")
}

private func detectLANIP() -> String {
    var ifaddr: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return "127.0.0.1" }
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
    return preferred ?? fallback ?? "127.0.0.1"
}

private func pickFreeLoopbackPort() -> UInt16 {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { return 9029 }
    defer { close(fd) }
    var addr = sockaddr_in()
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = 0
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")
    let bound = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
            bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard bound == 0 else { return 9029 }
    var boundAddr = sockaddr_in()
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    let ok = withUnsafeMutablePointer(to: &boundAddr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
            getsockname(fd, sockPtr, &len)
        }
    }
    return ok == 0 ? UInt16(bigEndian: boundAddr.sin_port) : 9029
}

private struct RuleSnapshot: Codable {
    var hostMatches: [String]
    var blockMatches: [String]
    var allowMatches: [String]
    var source: String
    var updatedAt: String
    var blockMode: String
    var summary: String {
        let t = updatedAt.replacingOccurrences(of: "T", with: " ").prefix(16)
        return "来源 \(source) · 重定向 \(hostMatches.count) · 阻断 \(blockMatches.count) · 放行 \(allowMatches.count) · 更新 \(t)"
    }
}

struct PayloadItem: Identifiable {
    let id: String
    let fileName: String
    let version: String
    let size: Int64
    var sizeText: String {
        size >= 1_000_000 ? String(format: "%.2f MB", Double(size) / 1_000_000)
                          : String(format: "%.0f KB", Double(size) / 1_000)
    }
}

final class Controller: ObservableObject {
    @Published var running = false
    @Published var busy = false
    @Published var statusText = "启动中…"
    @Published var uiLogs = ""
    @Published var fileLogs = ""
    @Published var payloads: [PayloadItem] = []
    /// 未勾选的 payload 文件名（存 payload-selection.json；新导入的默认勾选）
    @Published var unselected: Set<String> = []
    @Published var ps5IP = "192.168.1.8" {
        didSet { savePS5IP() }
    }
    @Published var showRawLog = false
    @Published var followTail = true
    @Published var ruleText = "规则加载中…"
    /// 仅发送 Payload 模式：不启动本地 DNS/HTTPS 服务（不发 Touch ID、不检查防火墙），
    /// 只通过 elfldr 9021 向 PS5 发送 payload。适合 PS5 已用离线 autoloader 完成注入时。
    @Published var sendOnly = UserDefaults.standard.bool(forKey: "sendOnlyMode")

    let hostIP = detectLANIP()
    let supportDir = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/PS5助手", isDirectory: true)
    var controlPort: UInt16 = 9029
    var controlToken: String = ""

    var rootDir: URL { supportDir.appendingPathComponent("elnino", isDirectory: true) }
    var rulesURL: URL { supportDir.appendingPathComponent("rules.json") }
    var orderURL: URL { supportDir.appendingPathComponent("payload-order.json") }
    var ps5IPURL: URL { supportDir.appendingPathComponent("ps5-ip.txt") }
    var controlURL: URL { supportDir.appendingPathComponent("control.json") }
    var helperURL: URL { Bundle.main.resourceURL!.appendingPathComponent("elnino-dns") }
    var cacheDir: URL { rootDir.appendingPathComponent("payloads-cache", isDirectory: true) }
    var logURL: URL { supportDir.appendingPathComponent("elnino-dns.log") }
    var fwStateURL: URL { supportDir.appendingPathComponent("firewall-allow.txt") }
    var envStampURL: URL { supportDir.appendingPathComponent("daemon-env.txt") }
    private let fwTool = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    private let sudoersPath = "/etc/sudoers.d/ps5-assistant"
    private var firewallPending = false
    private var checkingUpdates = false
    private var didAutoCheckUpdates = false

    private var timer: Timer?

    init() {
        deployResourcesIfNeeded()
        try? FileManager.default.createDirectory(at: supportDir, withIntermediateDirectories: true)
        if !FileManager.default.fileExists(atPath: logURL.path) {
            FileManager.default.createFile(atPath: logURL.path, contents: nil)
        }
        // 复用控制通道（端口/token 是写入 launchd plist 的，不能重新生成）
        if let data = try? Data(contentsOf: controlURL),
           let info = try? JSONDecoder().decode(ControlInfo.self, from: data) {
            controlPort = info.port
            controlToken = info.token
        } else {
            controlPort = pickFreeLoopbackPort()
            controlToken = UUID().uuidString.replacingOccurrences(of: "-", with: "")
            saveControlInfo()
        }
        cleanupOrphanedAuth()
        loadPS5IP()
        appendLog(sendOnly
            ? "PS5助手 \(appVersion) 启动  |  仅发送 Payload 模式（不启动本地服务）|  目标 \(ps5IP):9021"
            : "PS5助手 \(appVersion) 启动  |  Mac IP \(hostIP)  |  等待手柄 R2 触发发送")
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            self?.poll()
        }
        // 生命周期跟随 App：退出 App 即停止本地服务
        NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification, object: nil, queue: nil
        ) { [weak self] _ in
            self?.stopServerSync()
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { [weak self] in
            guard let self = self else { return }
            if self.sendOnly {
                self.statusText = "仅发送模式（本地服务未启动）"
                self.appendLog("仅发送 Payload 模式：跳过本地服务启动，直接使用「发送 / 发送勾选的 Payload」")
                return
            }
            DispatchQueue.global(qos: .userInitiated).async {
                let alive = ControlServer.send(port: self.controlPort, token: self.controlToken, command: "STATUS", timeout: 0.3)?.hasPrefix("OK") == true
                let stampOK = self.envStampMatches()
                DispatchQueue.main.async {
                    if alive && stampOK {
                        self.appendLog("✓ 本地服务已在运行（随 App 启停，关闭 App 会自动停止）")
                        self.refresh()
                    } else {
                        if alive && !stampOK {
                            self.appendLog("检测到旧版后台常驻服务（开机自启模式），正在切换为「随 App 启停」")
                        }
                        self.startServer(force: true)
                    }
                }
            }
        }
    }

    private struct ControlInfo: Codable {
        let port: UInt16
        let token: String
    }

    private func saveControlInfo() {
        if let data = try? JSONEncoder().encode(ControlInfo(port: controlPort, token: controlToken)) {
            try? data.write(to: controlURL, options: .atomic)
        }
    }

    /// 清理上次 App 退出后残留、仍在等待 Touch ID 的 sudo 进程（宿主 PID 已不存在）
    /// 必须在后台执行且带超时：主线程同步 waitUntilExit 在沙盒/权限受限环境下会永久阻塞，导致窗口无法创建
    private func cleanupOrphanedAuth() {
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self = self else { return }
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/bin/ps")
            p.arguments = ["-axo", "pid=,command="]
            let pipe = Pipe()
            p.standardOutput = pipe
            p.standardError = FileHandle.nullDevice
            guard (try? p.run()) != nil else { return }
            let deadline = Date().addingTimeInterval(2.0)
            while p.isRunning && Date() < deadline {
                Thread.sleep(forTimeInterval: 0.05)
            }
            if p.isRunning {
                p.terminate()
                return
            }
            let out = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            let helperPath = self.helperURL.path
            var cleaned: [Int] = []
            for line in out.split(separator: "\n") {
                let text = String(line)
                guard text.contains("sudo /bin/sh -c"), text.contains(helperPath),
                      text.contains("--parent-pid"),
                      let range = text.range(of: "--parent-pid ") else { continue }
                let tail = text[range.upperBound...]
                let parentStr = tail.prefix(while: { $0.isNumber })
                guard let parent = Int(parentStr), parent > 0,
                      kill(pid_t(parent), 0) == -1 && errno == ESRCH,
                      let pid = Int(text.trimmingCharacters(in: .whitespaces).prefix(while: { $0.isNumber })) else { continue }
                kill(pid_t(pid), SIGTERM)
                cleaned.append(pid)
            }
            if !cleaned.isEmpty {
                DispatchQueue.main.async {
                    self.appendLog("已清理残留授权进程 PID \(cleaned.map(String.init).joined(separator: ", "))")
                }
            }
        }
    }

    deinit { timer?.invalidate() }

    private func deployResourcesIfNeeded() {
        guard let bundleRoot = Bundle.main.resourceURL?.appendingPathComponent("elnino", isDirectory: true),
              FileManager.default.fileExists(atPath: bundleRoot.appendingPathComponent("index.html").path) else { return }
        let fm = FileManager.default
        if !FileManager.default.fileExists(atPath: rootDir.appendingPathComponent("index.html").path) {
            try? fm.createDirectory(at: supportDir, withIntermediateDirectories: true)
            try? fm.copyItem(at: bundleRoot, to: rootDir)
        } else {
            // 升级 App 时同步页面脚本，保留 payloads-cache / certs
            let srcDst = rootDir.appendingPathComponent("src", isDirectory: true)
            try? fm.removeItem(at: srcDst)
            try? fm.copyItem(at: bundleRoot.appendingPathComponent("src", isDirectory: true), to: srcDst)
            for name in ["index.html", "styles.css"] {
                let s = bundleRoot.appendingPathComponent(name)
                let d = rootDir.appendingPathComponent(name)
                try? fm.removeItem(at: d)
                try? fm.copyItem(at: s, to: d)
            }
        }
    }

    private func loadPS5IP() {
        if let text = try? String(contentsOf: ps5IPURL),
           !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            ps5IP = text.trimmingCharacters(in: .whitespacesAndNewlines)
        } else {
            savePS5IP()
        }
    }

    private func savePS5IP() {
        try? ps5IP.trimmingCharacters(in: .whitespacesAndNewlines)
            .write(to: ps5IPURL, atomically: true, encoding: .utf8)
    }

    private func appendLog(_ line: String) {
        let ts = DateFormatter.localizedString(from: Date(), dateStyle: .none, timeStyle: .medium)
        uiLogs += "[\(ts)] \(line)\n"
        if uiLogs.count > 20000 { uiLogs = String(uiLogs.suffix(20000)) }
    }

    private func saveOrder() {
        let names = payloads.map(\.fileName)
        if let data = try? JSONEncoder().encode(names) {
            try? data.write(to: orderURL, options: .atomic)
        }
    }

    func refresh() {
        let fm = FileManager.default
        for line in PayloadCatalog.migrateVersionedNames(root: rootDir) {
            appendLog(line)
        }
        let map: [String: String] = [
            "onionhen": "OnionHEN",
            "aio-activator": "AIO-Activator",
            "elkerninostuff": "ElKerninoStuff",
            "pldmgr": "Payload Manager",
            "shadowmountplus": "ShadowMount+",
            "nanodns": "nanoDNS",
            "web-file-mgr": "web-file-mgr",
            "ftpsrv": "ftpsrv",
            "ps5upload": "PS5Upload",
            "autoloader": "ElNinoAutoloader"
        ]
        var byName: [String: PayloadItem] = [:]
        let versionByName = Dictionary(uniqueKeysWithValues: PayloadCatalog.resolvedEntries(root: rootDir).map { ($0.filename, $0.version) })
        if let files = try? fm.contentsOfDirectory(at: cacheDir, includingPropertiesForKeys: [.fileSizeKey]) {
            for f in files where f.pathExtension.lowercased() == "elf" {
                guard let data = try? Data(contentsOf: f, options: .mappedIfSafe),
                      data.count > 4, data[0] == 0x7f, data[1] == 0x45, data[2] == 0x4c, data[3] == 0x46 else { continue }
                let name = f.lastPathComponent
                let size = (try? f.resourceValues(forKeys: [.fileSizeKey]).fileSize).map(Int64.init) ?? Int64(data.count)
                let id = map.first { name.lowercased().contains($0.key.lowercased()) }?.value ?? name
                byName[name] = PayloadItem(id: id, fileName: name, version: versionByName[name] ?? "自定义", size: size)
            }
        }
        let savedOrder = (try? Data(contentsOf: orderURL))
            .flatMap { try? JSONDecoder().decode([String].self, from: $0) } ?? []
        let order = savedOrder.isEmpty
            ? PayloadCatalog.resolvedEntries(root: rootDir).map(\.filename)
            : savedOrder
        var ordered: [PayloadItem] = []
        for name in order {
            if let item = byName.removeValue(forKey: name) { ordered.append(item) }
        }
        ordered += byName.values.sorted { $0.fileName.localizedCompare($1.fileName) == .orderedAscending }
        payloads = ordered
        unselected = PayloadCatalog.loadExcluded(root: rootDir)
        saveOrder()

        if let data = try? Data(contentsOf: rulesURL),
           let snap = try? JSONDecoder().decode(RuleSnapshot.self, from: data) {
            ruleText = snap.summary
        } else {
            ruleText = "使用内置默认规则"
        }
        checkRunning()
        readFileLogs()
    }

    func movePayload(_ item: PayloadItem, up: Bool) {
        guard let idx = payloads.firstIndex(where: { $0.fileName == item.fileName }) else { return }
        let target = up ? idx - 1 : idx + 1
        guard target >= 0 && target < payloads.count else { return }
        payloads.swapAt(idx, target)
        saveOrder()
        appendLog("发送顺序调整: \(payloads.enumerated().map { "\($0.offset + 1).\($0.element.id)" }.joined(separator: " → "))")
    }

    func importPayloads() {
        let panel = NSOpenPanel()
        panel.title = "导入 ELF payload"
        if let elfType = UTType(filenameExtension: "elf") {
            panel.allowedContentTypes = [elfType]
        }
        panel.allowsMultipleSelection = true
        panel.canChooseDirectories = false
        panel.begin { [weak self] response in
            guard let self = self, response == .OK else { return }
            for url in panel.urls {
                guard let data = try? Data(contentsOf: url), data.count > 4,
                      data[0] == 0x7f, data[1] == 0x45, data[2] == 0x4c, data[3] == 0x46 else {
                    self.appendLog("✗ 不是合法 ELF: \(url.lastPathComponent)")
                    continue
                }
                let dest = self.cacheDir.appendingPathComponent(url.lastPathComponent)
                do {
                    try data.write(to: dest, options: .atomic)
                    self.appendLog("✓ 已导入 \(url.lastPathComponent) (\(data.count) bytes)")
                } catch {
                    self.appendLog("✗ 导入失败 \(url.lastPathComponent): \(error.localizedDescription)")
                }
            }
            self.refresh()
        }
    }

    private func chooseExportDirectory(title: String, completion: @escaping (URL) -> Void) {
        let panel = NSOpenPanel()
        panel.title = title
        panel.prompt = "导出到这里"
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = true
        panel.directoryURL = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first
        panel.begin { response in
            guard response == .OK, let dir = panel.url else { return }
            completion(dir)
        }
    }

    private func copyELF(_ item: PayloadItem, into folder: URL) -> Bool {
        let fm = FileManager.default
        let src = cacheDir.appendingPathComponent(item.fileName)
        do {
            try fm.createDirectory(at: folder, withIntermediateDirectories: true)
            let data = try Data(contentsOf: src, options: .mappedIfSafe)
            guard data.count > 4, data[0] == 0x7f, data[1] == 0x45, data[2] == 0x4c, data[3] == 0x46 else {
                appendLog("✗ 导出失败：\(item.fileName) 不是合法 ELF")
                return false
            }
            let dst = folder.appendingPathComponent(item.fileName)
            try data.write(to: dst, options: .atomic)
            appendLog("✓ 已导出 \(item.id) → \(dst.path) (\(item.sizeText))")
            return true
        } catch {
            appendLog("✗ 导出失败 \(item.id): \(error.localizedDescription)")
            return false
        }
    }

    /// 单个导出：直接把 ELF 写入用户所选目录，不新建子文件夹
    func export(_ item: PayloadItem) {
        chooseExportDirectory(title: "选择导出位置（直接导出 \(item.fileName)）") { [weak self] dir in
            guard let self = self else { return }
            _ = self.copyELF(item, into: dir)
        }
    }

    /// 导出已勾选：把勾选的 payload 平铺导出到用户所选目录，不新建子文件夹
    func exportSelected() {
        let chosen = payloads.filter { isSelected($0) }
        guard !chosen.isEmpty else {
            appendLog("⚠ 没有已勾选的 payload 可导出")
            return
        }
        chooseExportDirectory(title: "选择导出位置（将直接导出已勾选的 \(chosen.count) 个 ELF）") { [weak self] dir in
            guard let self = self else { return }
            var ok = 0
            for item in chosen {
                if self.copyELF(item, into: dir) { ok += 1 }
            }
            self.appendLog("✓ 导出已勾选完成：\(ok)/\(chosen.count) 个 → \(dir.path)")
        }
    }

    /// 一键导出：全部 payload 直接平铺导出到用户所选目录，不新建子文件夹
    func exportAll() {
        let chosen = payloads
        guard !chosen.isEmpty else {
            appendLog("⚠ 缓存中没有可导出的 ELF")
            return
        }
        chooseExportDirectory(title: "选择导出位置（将直接导出全部 \(chosen.count) 个 ELF）") { [weak self] dir in
            guard let self = self else { return }
            var ok = 0
            for item in chosen {
                if self.copyELF(item, into: dir) { ok += 1 }
            }
            self.appendLog("✓ 一键导出完成：\(ok)/\(chosen.count) 个 → \(dir.path)")
        }
    }

    private func checkRunning() {
        if sendOnly {
            running = false
            if !busy { statusText = "仅发送模式（本地服务未启动）" }
            return
        }
        let reply = ControlServer.send(port: controlPort, token: controlToken, command: "STATUS", timeout: 0.3)
        let alive = reply?.hasPrefix("OK") == true
        running = alive
        if alive && !didAutoCheckUpdates {
            didAutoCheckUpdates = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) { [weak self] in
                self?.checkForUpdates(silent: true)
            }
        }
        if alive && firewallPending {
            firewallPending = false
            if firewallPermitted() {
                markFirewallFixed()
                appendLog("✓ 已自动放行防火墙入站（elnino-dns）")
                statusText = "运行中"
                return
            } else {
                appendLog("⚠ 防火墙入站放行可能未生效（PS5 若提示无法连接服务器请检查系统防火墙）")
            }
        }
        if !busy { statusText = alive ? "运行中" : "已停止" }
    }

    // MARK: - 防火墙入站放行（elnino-dns 为 adhoc 签名，每次重打包 cdhash 都会变，旧放行条目会失效）

    private func helperHash() -> String {
        guard let data = try? Data(contentsOf: helperURL) else { return "" }
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    /// 调用系统防火墙工具查询 elnino-dns 的入站放行状态（无需 root）
    private func firewallPermitted() -> Bool {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: fwTool)
        p.arguments = ["--getappblocked", helperURL.path]
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        do {
            try p.run()
            p.waitUntilExit()
        } catch {
            return false
        }
        let out = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        let lower = out.lowercased()
        if lower.contains("block") || out.contains("阻止") || out.contains("拒绝") || out.contains("不允许") { return false }
        return lower.contains("permit") || lower.contains("allow") || out.contains("允许") || out.contains("准许")
    }

    /// 需要放行的条件：系统显示未放行，或 elnino-dns 二进制已更新（放行记录对应旧签名）
    private func firewallNeedsFix() -> Bool {
        guard firewallPermitted() else { return true }
        let saved = (try? String(contentsOf: fwStateURL, encoding: .utf8)) ?? ""
        return saved.trimmingCharacters(in: .whitespacesAndNewlines) != "\(helperURL.path)|\(helperHash())"
    }

    private func markFirewallFixed() {
        try? "\(helperURL.path)|\(helperHash())".write(to: fwStateURL, atomically: true, encoding: .utf8)
    }

    private func firewallCommand() -> String {
        let p = shQuote(helperURL.path)
        return "\(fwTool) --remove \(p) >/dev/null 2>&1 || true; \(fwTool) --add \(p) >/dev/null 2>&1 || true; \(fwTool) --unblockapp \(p) >/dev/null 2>&1 || true"
    }

    /// 阻塞等待的 Touch ID 提权执行（短命令，如防火墙放行）
    private func runSudoBlocking(_ command: String, timeout: TimeInterval = 120, completion: @escaping (Bool, String) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/script")
            p.arguments = ["-q", "/dev/null", "/usr/bin/sudo", "/bin/sh", "-c", command]
            let pipe = Pipe()
            p.standardOutput = pipe
            p.standardError = pipe
            p.standardInput = FileHandle.nullDevice
            do {
                try p.run()
            } catch {
                DispatchQueue.main.async { completion(false, "执行失败: \(error.localizedDescription)") }
                return
            }
            let deadline = Date().addingTimeInterval(timeout)
            while p.isRunning && Date() < deadline { Thread.sleep(forTimeInterval: 0.05) }
            var timedOut = false
            if p.isRunning {
                p.terminate()
                timedOut = true
            }
            let raw = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            let cleaned = raw.replacingOccurrences(of: "\u{4}", with: "")
                .replacingOccurrences(of: "\r", with: "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            DispatchQueue.main.async {
                completion(!timedOut && p.terminationStatus == 0, timedOut ? "等待 Touch ID 超时" : cleaned)
            }
        }
    }

    /// 服务已在运行时，单独发起一次 Touch ID 授权来补放行
    private func applyFirewallStandalone() {
        guard !busy else { return }
        busy = true
        statusText = "请求 Touch ID 放行防火墙…"
        appendLog("检测到 elnino-dns 未放行入站（首次运行或程序已更新），请求 Touch ID 自动放行")
        runSudoBlocking(firewallCommand()) { [weak self] ok, out in
            guard let self = self else { return }
            self.busy = false
            if ok && self.firewallPermitted() {
                self.markFirewallFixed()
                self.firewallPending = false
                self.appendLog("✓ 已自动放行防火墙入站（elnino-dns）")
            } else {
                self.appendLog("✗ 防火墙自动放行失败: \(out.isEmpty ? "未获得授权" : out)")
            }
            self.refresh()
        }
    }

    private func readFileLogs() {
        guard let data = try? Data(contentsOf: logURL),
              let text = String(data: data, encoding: .utf8) else { return }
        fileLogs = String(text.suffix(12000))
    }

    private func poll() {
        checkRunning()
        readFileLogs()
    }

    private func runAppleScript(_ script: String, completion: @escaping (String) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            p.arguments = ["-e", script]
            let out = Pipe(); let err = Pipe()
            p.standardOutput = out; p.standardError = err
            do {
                try p.run()
                p.waitUntilExit()
                let o = String(data: out.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                let e = String(data: err.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                DispatchQueue.main.async {
                    completion(p.terminationStatus == 0 ? o : "授权失败: \(e.trimmingCharacters(in: .whitespacesAndNewlines))")
                }
            } catch {
                DispatchQueue.main.async { completion("执行失败: \(error.localizedDescription)") }
            }
        }
    }

    private func runHelper(_ args: [String], completion: @escaping (String) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            let p = Process()
            p.executableURL = self.helperURL
            p.arguments = args
            let out = Pipe(); let err = Pipe()
            p.standardOutput = out; p.standardError = err
            do {
                try p.run()
                p.waitUntilExit()
                let o = String(data: out.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                let e = String(data: err.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                DispatchQueue.main.async { completion((o + e).trimmingCharacters(in: .whitespacesAndNewlines)) }
            } catch {
                DispatchQueue.main.async { completion("执行失败: \(error.localizedDescription)") }
            }
        }
    }

    /// 通过 sudo（pam_tid.so）提权，弹 Touch ID 验证而非 AppleScript 的密码框。
    /// script(1) 分配伪终端，让 sudo 拿到 PAM_TTY 从而触发 pam_tid.so。
    /// watchdogPID 非空时，宿主 App 退出会连带终止仍在等待指纹的授权子进程。
    /// 注意：不用 osascript 拉起后台授权链——后台子进程会继承 AppleScript 的管道 fd，
    /// 导致 osascript 永不退出、completion 永不回调，UI 卡死在「请求 Touch ID 验证…」。
    private func runViaTouchID(_ command: String, watchdogPID: Int? = nil, completion: @escaping (String) -> Void) {
        let inner = "/usr/bin/script -q /dev/null /usr/bin/sudo /bin/sh -c \(shQuote(command)) >> \(shQuote(logURL.path)) 2>&1 < /dev/null &"
        let launch: String
        if let appPID = watchdogPID {
            launch = "(\(inner) child=$!; while /bin/kill -0 \(appPID) 2>/dev/null; do /bin/sleep 1; done; /bin/kill -TERM $child 2>/dev/null || true; /usr/bin/pkill -P $child 2>/dev/null || true) > /dev/null 2>&1 < /dev/null &"
        } else {
            launch = inner
        }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sh")
        p.arguments = ["-c", launch]
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        p.standardInput = FileHandle.nullDevice
        do {
            try p.run()
            p.waitUntilExit()
            // 授权链已拉起，立即释放 busy；真实运行状态由 1 秒轮询的 STATUS 通道反映
            completion("")
        } catch {
            completion("执行失败: \(error.localizedDescription)")
        }
    }

    // MARK: - 本地服务（生命周期跟随 App：开 App 启动，退出 App 停止，开机不自启）

    private let daemonLabel = "local.elninodns.server"
    private var daemonPlistPath: String { "/Library/LaunchDaemons/\(daemonLabel).plist" }

    private func xmlEscape(_ s: String) -> String {
        s.replacingOccurrences(of: "&", with: "&amp;")
         .replacingOccurrences(of: "<", with: "&lt;")
         .replacingOccurrences(of: ">", with: "&gt;")
    }

    /// 服务 plist 内容。RunAtLoad/KeepAlive 均 false：开机不自启，只由 App 启停。
    /// 刻意不写死 --host，由 elnino-dns 启动时自动探测本机局域网 IP。
    private func daemonPlistContent() -> String {
        let args = [
            helperURL.path, "serve",
            "--root", rootDir.path,
            "--rules", rulesURL.path,
            "--control-port", String(controlPort),
            "--control-token", controlToken
        ]
        let argXML = args.map { "        <string>\(xmlEscape($0))</string>" }.joined(separator: "\n")
        return """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>Label</key>
            <string>\(daemonLabel)</string>
            <key>ProgramArguments</key>
            <array>
        \(argXML)
            </array>
            <key>RunAtLoad</key>
            <false/>
            <key>KeepAlive</key>
            <false/>
            <key>ThrottleInterval</key>
            <integer>5</integer>
            <key>StandardOutPath</key>
            <string>\(xmlEscape(logURL.path))</string>
            <key>StandardErrorPath</key>
            <string>\(xmlEscape(logURL.path))</string>
        </dict>
        </plist>
        """
    }

    private func daemonPlistMatches() -> Bool {
        guard let data = FileManager.default.contents(atPath: daemonPlistPath),
              let text = String(data: data, encoding: .utf8) else { return false }
        return text == daemonPlistContent()
    }

    /// 仅允许「启停本服务」的免密 sudo 规则，避免每次打开 App 都要按 Touch ID
    private func sudoersContent() -> String {
        let user = NSUserName()
        return """
        # PS5助手：允许免密启停本地 elnino 服务（由 PS5助手.app 自动维护）
        \(user) ALL=(root) NOPASSWD: /bin/launchctl kickstart -k system/\(daemonLabel)
        \(user) ALL=(root) NOPASSWD: /bin/launchctl kickstart system/\(daemonLabel)
        \(user) ALL=(root) NOPASSWD: /bin/launchctl bootstrap system \(daemonPlistPath)
        \(user) ALL=(root) NOPASSWD: /bin/launchctl bootout system/\(daemonLabel)
        """
    }

    private func envStampContent() -> String {
        "\(daemonPlistContent())\n---\n\(sudoersContent())"
    }

    private func envStampMatches() -> Bool {
        guard let saved = try? String(contentsOf: envStampURL, encoding: .utf8) else { return false }
        return saved == envStampContent()
    }

    func startServer(force: Bool = false) {
        guard !busy, force || !running else { return }
        busy = true
        statusText = "启动服务…"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            let needsFW = self.firewallNeedsFix()
            let stampOK = self.envStampMatches()
            DispatchQueue.main.async {
                if needsFW || !stampOK {
                    // 首次 / 升级 / 二进制更新：一次 Touch ID 完成放行 + 安装环境
                    self.launchServer(needsFirewall: needsFW)
                } else {
                    self.startDaemonPasswordless { ok in
                        if ok {
                            self.busy = false
                            self.appendLog("✓ 本地服务已启动（随 App 运行）")
                            DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { self.refresh() }
                        } else {
                            self.launchServer(needsFirewall: false)
                        }
                    }
                }
            }
        }
    }

    /// 免密启停（依赖已安装的 sudoers 规则）；失败时调用方回退到 Touch ID 流程
    private func startDaemonPasswordless(completion: @escaping (Bool) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            func sudo(_ args: [String]) -> Int32 {
                let p = Process()
                p.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
                p.arguments = ["-n"] + args
                p.standardOutput = FileHandle.nullDevice
                p.standardError = FileHandle.nullDevice
                p.standardInput = FileHandle.nullDevice
                do {
                    try p.run()
                    p.waitUntilExit()
                    return p.terminationStatus
                } catch { return -1 }
            }
            var ok = sudo(["/bin/launchctl", "kickstart", "-k", "system/\(self.daemonLabel)"]) == 0
            if !ok {
                _ = sudo(["/bin/launchctl", "bootstrap", "system", self.daemonPlistPath])
                ok = sudo(["/bin/launchctl", "kickstart", "-k", "system/\(self.daemonLabel)"]) == 0
            }
            DispatchQueue.main.async { completion(ok) }
        }
    }

    /// 写入 plist / sudoers 并注册服务（启动它）；顺带清掉残留 serve 进程
    private func launchDaemonCommand() -> String {
        let b64 = Data(daemonPlistContent().utf8).base64EncodedString()
        let plist = shQuote(daemonPlistPath)
        let servePattern = shQuote(helperURL.path + " serve")
        let appPID = ProcessInfo.processInfo.processIdentifier
        let sudoersB64 = Data(sudoersContent().utf8).base64EncodedString()
        let stampB64 = Data(envStampContent().utf8).base64EncodedString()
        let stamp = shQuote(envStampURL.path)
        let sudoersTmp = "/tmp/ps5-assistant.sudoers.tmp"
        return [
            "mkdir -p /Library/LaunchDaemons",
            "printf '%s' '\(b64)' | /usr/bin/base64 -D > \(plist)",
            "chown root:wheel \(plist)",
            "chmod 644 \(plist)",
            "printf '%s' '\(sudoersB64)' | /usr/bin/base64 -D > \(sudoersTmp)",
            "if /usr/sbin/visudo -cf \(sudoersTmp) >/dev/null 2>&1; then /usr/bin/install -m 440 -o root -g wheel \(sudoersTmp) /etc/sudoers.d/ps5-assistant && echo '[PS5助手] 免密启停规则已安装'; else echo '[PS5助手] sudoers 校验失败，保持 Touch ID 方式'; fi",
            "/bin/rm -f \(sudoersTmp)",
            "/bin/launchctl bootout system/\(daemonLabel) >/dev/null 2>&1 || true",
            "/usr/bin/pkill -f \(servePattern) >/dev/null 2>&1 || true",
            "/bin/sleep 1",
            // launchd 在刚 bootout 后立刻 bootstrap 偶发 EIO(5)，重试几次
            "ok=0; for i in 1 2 3 4 5 6; do if /bin/launchctl bootstrap system \(plist); then ok=1; break; fi; /bin/sleep 2; done",
            "/bin/launchctl enable system/\(daemonLabel) >/dev/null 2>&1 || true",
            "if [ \"$ok\" = 1 ]; then /bin/launchctl kickstart -k system/\(daemonLabel) >/dev/null 2>&1 || true; printf '%s' '\(stampB64)' | /usr/bin/base64 -D > \(stamp); echo '[PS5助手] 本地服务已注册并启动（随 App 启停）'; else echo '[PS5助手] launchctl bootstrap 失败（已重试 6 次）'; fi",
            ": --parent-pid \(appPID)"
        ].joined(separator: "; ")
    }

    private func launchServer(needsFirewall: Bool) {
        firewallPending = needsFirewall
        if needsFirewall {
            statusText = "请求 Touch ID（放行防火墙 + 准备服务环境）…"
            appendLog("防火墙未放行 elnino-dns（或程序已更新），将在本次 Touch ID 授权中自动放行入站并更新本地服务")
        } else {
            statusText = "请求 Touch ID（准备服务环境）…"
            appendLog("更新本地服务配置（仅一次授权；之后开 App 自动启动、退出 App 自动停止，无需再按指纹）")
        }
        saveControlInfo()
        let appPID = ProcessInfo.processInfo.processIdentifier
        let fwPrefix = needsFirewall ? firewallCommand() + "; " : ""
        runViaTouchID("\(fwPrefix)\(launchDaemonCommand())", watchdogPID: Int(appPID)) { [weak self] result in
            guard let self = self else { return }
            self.busy = false
            if result.hasPrefix("授权失败") || result.hasPrefix("执行失败") {
                self.statusText = "未授权"
                self.firewallPending = false
                self.appendLog(result)
            } else {
                self.appendLog("已请求 Touch ID 验证，请在系统弹窗中确认指纹")
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { self.refresh() }
            }
        }
    }

    func stopServer() {
        guard !busy else { return }
        busy = true
        statusText = "停止中…"
        let reply = ControlServer.send(port: controlPort, token: controlToken, command: "QUIT", timeout: 0.8)
        if reply?.hasPrefix("OK") == true {
            busy = false
            appendLog("服务已停止（重开 App 会再次启动）")
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { self.refresh() }
            return
        }
        let cmd = "/bin/launchctl bootout system/\(daemonLabel) >/dev/null 2>&1 || true; /usr/bin/pkill -f \(shQuote(helperURL.path + " serve")) >/dev/null 2>&1 || true"
        runViaTouchID(cmd) { [weak self] result in
            guard let self = self else { return }
            self.busy = false
            self.appendLog(result.hasPrefix("授权失败") ? result : "服务已停止")
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { self.refresh() }
        }
    }

    /// App 退出时同步通知服务自行退出（服务随 App 生命周期）
    func stopServerSync() {
        let reply = ControlServer.send(port: controlPort, token: controlToken, command: "QUIT", timeout: 1.0)
        if reply?.hasPrefix("OK") == true {
            appendLog("App 退出，本地服务已停止")
        }
    }

    /// 切换「仅发送 Payload」/「完整服务」模式
    func setSendOnly(_ on: Bool) {
        guard on != sendOnly else { return }
        sendOnly = on
        UserDefaults.standard.set(on, forKey: "sendOnlyMode")
        if on {
            if running {
                _ = ControlServer.send(port: controlPort, token: controlToken, command: "QUIT", timeout: 0.8)
            }
            busy = false
            statusText = "仅发送模式（本地服务未启动）"
            appendLog("已切换为「仅发送 Payload」模式：不启动 DNS/HTTPS 服务，只向 \(ps5IP):9021 发送 payload")
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { self.refresh() }
        } else {
            appendLog("已切换为「完整服务」模式，启动本地服务…")
            startServer()
        }
    }

    func probeAndSyncRules() {
        appendLog("▶ 探测 151.80.59.238 并自动同步规则 …")
        runHelper(["probe", "--apply", "--rules", rulesURL.path]) { [weak self] out in
            guard let self = self else { return }
            self.appendLog(out)
            self.refresh()
            if self.running {
                _ = ControlServer.send(port: self.controlPort, token: self.controlToken, command: "RELOAD")
                self.appendLog("已通知运行中的服务热重载规则")
            }
        }
    }

    private func ensurePayloads() {
        appendLog("▶ 校验 / 补齐默认 payload 缓存（SHA-256）…")
        runHelper(["fetch", "--root", rootDir.path]) { [weak self] out in
            guard let self = self else { return }
            self.appendLog(out.isEmpty ? "缓存已是最新" : out)
            self.refresh()
        }
    }

    func fetchPayloads() {
        appendLog("▶ 校验 / 更新 payload：检查 GitHub 最新发布 …")
        checkForUpdates(silent: false, fallbackEnsure: true)
    }

    private struct UpdateItem {
        let id: String
        let fileName: String
        let current: String
        let latest: String
        let url: String
        let asset: String
        let sha256: String
    }

    /// 查询 GitHub 最新 release；有更新则弹窗询问，无更新时（fallbackEnsure）继续做缓存 SHA-256 校验。
    private func checkForUpdates(silent: Bool, fallbackEnsure: Bool = false) {
        guard !checkingUpdates else { return }
        checkingUpdates = true
        runHelper(["check-updates", "--root", rootDir.path]) { [weak self] out in
            guard let self = self else { return }
            self.checkingUpdates = false
            var updates: [UpdateItem] = []
            var upToDate = 0
            var errors: [String] = []
            for line in out.split(separator: "\n") {
                let parts = line.components(separatedBy: "\t")
                guard let head = parts.first else { continue }
                if head == "UPDATE", parts.count >= 8 {
                    updates.append(UpdateItem(
                        id: parts[1], fileName: parts[2], current: parts[3], latest: parts[4],
                        url: parts[5], asset: parts[6], sha256: parts[7]
                    ))
                } else if head == "UP2DATE" {
                    upToDate += 1
                } else if head == "ERROR", parts.count >= 3 {
                    errors.append("\(parts[1]): \(parts[2])")
                }
            }
            if !updates.isEmpty {
                self.appendLog("发现 \(updates.count) 个 payload 有更新: " + updates.map { "\($0.id) \($0.current) → \($0.latest)" }.joined(separator: "，"))
                self.promptUpdates(updates)
            } else if fallbackEnsure {
                if !errors.isEmpty {
                    self.appendLog("⚠ 检查更新失败: " + errors.joined(separator: "；"))
                } else if !silent {
                    self.appendLog("✓ payload 无新版本（\(upToDate) 项）")
                }
                self.ensurePayloads()
            } else if !silent {
                if errors.isEmpty {
                    self.appendLog("✓ payload 均为最新（\(upToDate) 项）")
                } else {
                    self.appendLog("⚠ 检查更新失败: " + errors.joined(separator: "；"))
                }
            }
        }
    }

    private func promptUpdates(_ updates: [UpdateItem]) {
        let alert = NSAlert()
        alert.alertStyle = .informational
        alert.messageText = "发现 \(updates.count) 个 payload 新版本"
        let lines = updates.map { "• \($0.id)：\($0.current) → \($0.latest)" }.joined(separator: "\n")
        alert.informativeText = lines + "\n\n是否现在下载并校验 SHA-256 后替换缓存？"
        alert.addButton(withTitle: "更新")
        alert.addButton(withTitle: "暂不更新")
        NSApp.activate(ignoringOtherApps: true)
        if alert.runModal() == .alertFirstButtonReturn {
            performUpdates(updates)
        } else {
            appendLog("已忽略本次更新提示")
        }
    }

    private func performUpdates(_ items: [UpdateItem], index: Int = 0, updatedIDs: [String] = []) {
        guard index < items.count else {
            appendLog("✓ payload 更新完成")
            refresh()
            if !updatedIDs.isEmpty { promptExportUpdated(updatedIDs) }
            return
        }
        let it = items[index]
        appendLog("▶ 下载更新 \(it.id) \(it.current) → \(it.latest) …")
        var args = ["update", "--root", rootDir.path, "--filename", it.fileName,
                    "--url", it.url, "--version", it.latest, "--asset", it.asset]
        if !it.sha256.isEmpty { args += ["--sha256", it.sha256] }
        runHelper(args) { [weak self] out in
            guard let self = self else { return }
            self.appendLog(out.isEmpty ? "更新 \(it.id) 完成" : out)
            self.refresh()
            let failed = out.contains("更新失败")
            let ids = failed ? updatedIDs : updatedIDs + [it.id]
            self.performUpdates(items, index: index + 1, updatedIDs: ids)
        }
    }

    /// 更新完成后询问是否把刚更新的 payload 导出到文件夹
    private func promptExportUpdated(_ ids: [String]) {
        let want = Set(ids)
        let updated = payloads.filter { want.contains($0.id) }
        guard !updated.isEmpty else { return }
        let alert = NSAlert()
        alert.alertStyle = .informational
        alert.messageText = "已更新 \(updated.count) 个 payload"
        let lines = updated.map { "• \($0.id)：\($0.version)（\($0.fileName)）" }.joined(separator: "\n")
        alert.informativeText = lines + "\n\n是否把更新后的 payload 导出到文件夹？"
        alert.addButton(withTitle: "导出更新后的 Payload")
        alert.addButton(withTitle: "暂不导出")
        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else {
            appendLog("已跳过导出更新后的 payload")
            return
        }
        chooseExportDirectory(title: "选择导出位置（直接导出更新后的 \(updated.count) 个 ELF）") { [weak self] dir in
            guard let self = self else { return }
            var ok = 0
            for item in updated {
                if self.copyELF(item, into: dir) { ok += 1 }
            }
            self.appendLog("✓ 导出更新后的 payload 完成：\(ok)/\(updated.count) 个 → \(dir.path)")
        }
    }

    func isSelected(_ item: PayloadItem) -> Bool {
        !unselected.contains(item.fileName)
    }

    func setSelected(_ item: PayloadItem, _ on: Bool) {
        if on { unselected.remove(item.fileName) } else { unselected.insert(item.fileName) }
        PayloadCatalog.saveExcluded(unselected, root: rootDir)
        appendLog(on ? "☑ 勾选 \(item.id)" : "☐ 取消勾选 \(item.id)（批量发送 / R2 将跳过）")
    }

    func setAllSelected(_ on: Bool) {
        unselected = on ? [] : Set(payloads.map(\.fileName))
        PayloadCatalog.saveExcluded(unselected, root: rootDir)
        appendLog(on ? "已全选 \(payloads.count) 个 payload" : "已全部取消勾选")
    }

    func send(_ item: PayloadItem) {
        appendLog("▶ 发送 \(item.id) → \(ps5IP):9021 …")
        runHelper(["send", item.fileName, "--ps5", ps5IP, "--root", rootDir.path]) { [weak self] out in
            guard let self = self else { return }
            self.appendLog(out.isEmpty ? "\(item.id) 已发送" : out)
        }
    }

    func sendAll() {
        let chosen = payloads.filter { isSelected($0) }
        guard !chosen.isEmpty else {
            appendLog("⚠ 未勾选任何 payload，先在列表里勾选")
            return
        }
        appendLog("▶ 按软件顺序发送已勾选的 \(chosen.count) 个 payload（\(chosen.map(\.id).joined(separator: " → "))）→ \(ps5IP):9021 …")
        runHelper(["send-all", "--ps5", ps5IP, "--root", rootDir.path]) { [weak self] out in
            self?.appendLog(out.isEmpty ? "顺序发送完成" : out)
        }
    }
}

struct ContentView: View {
    @ObservedObject var ctrl: Controller

    private var logText: String {
        ctrl.showRawLog ? ctrl.fileLogs : ctrl.uiLogs
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            header
            statusBar
            HSplitView {
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        if !ctrl.sendOnly { rulesSection }
                        ps5Section
                        payloadSection
                    }
                    .padding(.trailing, 8)
                    .padding(.bottom, 4)
                }
                .frame(minWidth: 340, idealWidth: 400, maxWidth: 460)
                .scrollIndicators(.visible)
                logPanel
                    .frame(minWidth: 440, maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .padding(16)
        .frame(minWidth: 940, minHeight: 580)
    }

    private var header: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("PS5助手").font(.title2).bold()
                Text("PS5 DNS 劫持 · 本地 elnino 托管 · Payload 注入")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
        }
    }

    private var statusBar: some View {
        HStack(spacing: 10) {
            Circle().fill(ctrl.running ? Color.green : Color.gray).frame(width: 10, height: 10)
            Text(ctrl.statusText).font(.headline)
            Text(ctrl.sendOnly ? "（仅发送 Payload · 不启动 DNS/HTTPS）" : "（随 App 启停 · 打开 App 即启动 · 退出 App 即停止）")
                .font(.caption).foregroundStyle(.secondary)
            Spacer()
            Picker("", selection: Binding(get: { ctrl.sendOnly }, set: { ctrl.setSendOnly($0) })) {
                Text("完整服务").tag(false)
                Text("仅发送 Payload").tag(true)
            }
            .pickerStyle(.segmented).labelsHidden().frame(width: 200).disabled(ctrl.busy)
            if !ctrl.sendOnly {
                if ctrl.running {
                    Button("停止服务") { ctrl.stopServer() }.disabled(ctrl.busy)
                } else {
                    Button("手动启动") { ctrl.startServer() }
                        .buttonStyle(.borderedProminent).disabled(ctrl.busy)
                }
            }
        }
        .padding(12)
        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 10))
    }

    private var rulesSection: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text("当前规则").font(.headline)
            Text(ctrl.ruleText).font(.caption2).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 8) {
                Button("探测 151.80.59.238 并同步规则") { ctrl.probeAndSyncRules() }
                    .font(.caption)
                Text("→ 自动归纳并热重载").font(.caption2).foregroundStyle(.secondary)
            }
        }
    }

    private var ps5Section: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("PS5 设置").font(.headline)
            Text(ctrl.sendOnly
                 ? "直接向 PS5 的 elfldr (9021) 发送 payload，不启动本机 DNS/HTTPS 服务（需 PS5 已完成注入、elfldr 在线）"
                 : "主 DNS：\(ctrl.hostIP)（副 DNS 留空）→ 打开「用户指南」即自动运行 elnino")
                .font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 8) {
                Text("PS5 IP").font(.caption).foregroundStyle(.secondary)
                TextField("192.168.1.8", text: $ctrl.ps5IP)
                    .textFieldStyle(.roundedBorder).frame(width: 130)
                Spacer()
            }
        }
    }

    private var payloadSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Payload 发送").font(.headline)
                Spacer()
                Button("校验 / 更新") { ctrl.fetchPayloads() }.font(.caption)
                Button("导入 ELF") { ctrl.importPayloads() }.font(.caption)
                Button("一键导出") { ctrl.exportAll() }.font(.caption)
            }
            Text(ctrl.sendOnly
                 ? "仅发送模式：勾选后点「发送勾选的 Payload」直接推送到 PS5:9021（无需本地服务）"
                 : "注入流程跑完后按手柄 R2，只按下方顺序发送已勾选的 payload")
                .font(.caption2).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if !ctrl.payloads.isEmpty {
                HStack(spacing: 8) {
                    Text("已勾选 \(ctrl.payloads.filter { ctrl.isSelected($0) }.count)/\(ctrl.payloads.count)")
                        .font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    Button("全选") { ctrl.setAllSelected(true) }.font(.caption).disabled(ctrl.busy)
                    Button("全不选") { ctrl.setAllSelected(false) }.font(.caption).disabled(ctrl.busy)
                }
            }
            ForEach(Array(ctrl.payloads.enumerated()), id: \.element.id) { index, item in
                HStack(spacing: 8) {
                    Toggle("", isOn: Binding(
                        get: { ctrl.isSelected(item) },
                        set: { ctrl.setSelected(item, $0) }
                    ))
                    .labelsHidden()
                    .toggleStyle(.checkbox)
                    .disabled(ctrl.busy)
                    VStack(alignment: .leading, spacing: 1) {
                        Text("\(index + 1). \(item.id) · \(item.version)").font(.subheadline).bold()
                        Text("\(item.fileName) · \(item.sizeText)")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("↑") { ctrl.movePayload(item, up: true) }
                        .font(.caption).disabled(index == 0)
                        .frame(width: 24)
                    Button("↓") { ctrl.movePayload(item, up: false) }
                        .font(.caption).disabled(index == ctrl.payloads.count - 1)
                        .frame(width: 24)
                    Button("导出") { ctrl.export(item) }
                        .font(.caption)
                    Button("发送") { ctrl.send(item) }
                        .font(.caption).disabled(ctrl.busy)
                }
                .padding(.horizontal, 10).padding(.vertical, 6)
                .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 8))
            }
            if ctrl.payloads.isEmpty {
                Text("缓存为空，点「校验 / 更新」或「导入 ELF」").font(.caption).foregroundStyle(.secondary)
            } else {
                HStack(spacing: 8) {
                    Spacer()
                    Button("导出已勾选") { ctrl.exportSelected() }
                        .font(.caption)
                        .disabled(!ctrl.payloads.contains { ctrl.isSelected($0) })
                    Button("发送勾选的 Payload") { ctrl.sendAll() }
                        .font(.caption)
                        .disabled(ctrl.busy || !ctrl.payloads.contains { ctrl.isSelected($0) })
                }
            }
        }
    }

    private var logPanel: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                Text("日志").font(.headline)
                Picker("", selection: $ctrl.showRawLog) {
                    Text("操作日志").tag(false)
                    Text("服务输出").tag(true)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 180)
                Spacer()
                Toggle("跟随最新", isOn: $ctrl.followTail).toggleStyle(.checkbox).font(.caption)
                Button("复制") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(logText, forType: .string)
                }
                .font(.caption)
                if !ctrl.showRawLog {
                    Button("清空") { ctrl.uiLogs = "" }.font(.caption)
                }
            }
            ScrollViewReader { proxy in
                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        Text(logText.isEmpty ? "（暂无日志）" : logText)
                            .font(.system(size: 12, weight: .regular, design: .monospaced))
                            .lineSpacing(3)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .textSelection(.enabled)
                        Color.clear.frame(height: 1).id("logBottom")
                    }
                    .padding(12)
                }
                .scrollIndicators(.visible)
                .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(.quaternary))
                .onChange(of: logText) { _ in
                    guard ctrl.followTail else { return }
                    proxy.scrollTo("logBottom", anchor: .bottom)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }
}

let controller = Controller()
let window = NSWindow(
    contentRect: NSRect(x: 0, y: 0, width: 1120, height: 720),
    styleMask: [.titled, .closable, .miniaturizable, .resizable],
    backing: .buffered,
    defer: false
)
window.title = "PS5助手"
window.center()
window.contentView = NSHostingView(rootView: ContentView(ctrl: controller))
final class AppDelegate: NSObject, NSApplicationDelegate {
    // 关闭窗口即退出 App（本地服务生命周期跟随 App）
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

let appDelegate = AppDelegate()
NSApp.delegate = appDelegate

// 被 kill / 注销 / 关机（SIGTERM、SIGINT）时也先停服务再退出
signal(SIGTERM, SIG_IGN)
signal(SIGINT, SIG_IGN)
let sigTermSource = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .global())
sigTermSource.setEventHandler { controller.stopServerSync(); exit(0) }
sigTermSource.resume()
let sigIntSource = DispatchSource.makeSignalSource(signal: SIGINT, queue: .global())
sigIntSource.setEventHandler { controller.stopServerSync(); exit(0) }
sigIntSource.resume()

window.makeKeyAndOrderFront(nil)
NSApp.setActivationPolicy(.regular)
NSApp.activate(ignoringOtherApps: true)
NSApp.run()
