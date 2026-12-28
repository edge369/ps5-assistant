import SwiftUI
import AppKit
import Foundation
import Darwin
import CryptoKit
import UniformTypeIdentifiers

private let appVersion = "1.0.1"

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
    @Published var ps5IP = "192.168.1.8" {
        didSet { savePS5IP() }
    }
    @Published var showRawLog = false
    @Published var followTail = true
    @Published var ruleText = "规则加载中…"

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
    private let fwTool = "/usr/libexec/ApplicationFirewall/socketfilterfw"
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
        // 复用仍在运行的服务控制通道，避免重复拉起产生多个 Touch ID 弹窗
        if let data = try? Data(contentsOf: controlURL),
           let info = try? JSONDecoder().decode(ControlInfo.self, from: data),
           ControlServer.send(port: info.port, token: info.token, command: "STATUS", timeout: 0.3)?.hasPrefix("OK") == true {
            controlPort = info.port
            controlToken = info.token
        } else {
            controlPort = pickFreeLoopbackPort()
            controlToken = UUID().uuidString.replacingOccurrences(of: "-", with: "")
            saveControlInfo()
        }
        cleanupOrphanedAuth()
        loadPS5IP()
        appendLog("PS5助手 \(appVersion) 启动  |  Mac IP \(hostIP)  |  等待手柄 R2 触发发送")
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            self?.poll()
        }
        NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification, object: nil, queue: nil
        ) { [weak self] _ in
            self?.stopServerSync()
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { [weak self] in
            guard let self = self else { return }
            DispatchQueue.global(qos: .userInitiated).async {
                let needs = self.firewallNeedsFix()
                DispatchQueue.main.async {
                    if self.running {
                        if needs { self.applyFirewallStandalone() }
                    } else {
                        self.startServer()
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
        let map: [String: String] = [
            "nexhen": "nexHEN",
            "elkerninostuff": "ElKerninoStuff",
            "pldmgr": "Payload Manager",
            "shadowmountplus": "ShadowMount+",
            "nanodns": "nanoDNS",
            "web-file-mgr": "web-file-mgr",
            "ftpsrv": "ftpsrv"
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

    private func checkRunning() {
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

    func startServer() {
        guard !busy, !running else { return }
        busy = true
        statusText = "检查防火墙放行…"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let needs = self?.firewallNeedsFix() ?? false
            DispatchQueue.main.async { self?.launchServer(needsFirewall: needs) }
        }
    }

    private func launchServer(needsFirewall: Bool) {
        guard !running else {
            busy = false
            return
        }
        firewallPending = needsFirewall
        if needsFirewall {
            statusText = "请求 Touch ID（放行防火墙 + 启动服务）…"
            appendLog("防火墙未放行 elnino-dns（或程序已更新），将在本次 Touch ID 授权中自动放行入站")
        } else {
            statusText = "请求 Touch ID 验证…"
        }
        let appPID = ProcessInfo.processInfo.processIdentifier
        saveControlInfo()
        let fwPrefix = needsFirewall ? firewallCommand() + "; " : ""
        let serveCmd = "\(fwPrefix)\(shQuote(helperURL.path)) serve --root \(shQuote(rootDir.path)) --host \(shQuote(hostIP)) --rules \(shQuote(rulesURL.path)) --control-port \(controlPort) --control-token \(shQuote(controlToken)) --parent-pid \(appPID) >> \(shQuote(logURL.path)) 2>&1 < /dev/null"
        runViaTouchID(serveCmd, watchdogPID: Int(appPID)) { [weak self] result in
            guard let self = self else { return }
            self.busy = false
            if result.hasPrefix("授权失败") || result.hasPrefix("执行失败") {
                self.statusText = "未授权"
                self.firewallPending = false
                self.appendLog(result)
            } else {
                self.appendLog("已请求 Touch ID 验证，请在系统弹窗中确认指纹")
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { self.refresh() }
            }
        }
    }

    func stopServerSync() {
        let reply = ControlServer.send(port: controlPort, token: controlToken, command: "QUIT")
        if reply?.hasPrefix("OK") == true {
            appendLog("App 退出，服务已自动停止")
        }
        try? FileManager.default.removeItem(at: controlURL)
    }

    func stopServer() {
        guard !busy else { return }
        busy = true
        statusText = "停止中…"
        let reply = ControlServer.send(port: controlPort, token: controlToken, command: "QUIT")
        if reply?.hasPrefix("OK") == true {
            busy = false
            appendLog("服务已停止")
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { self.refresh() }
            return
        }
        let cmd = "pkill -f \(shQuote(helperURL.path)) || true"
        runViaTouchID(cmd) { [weak self] result in
            guard let self = self else { return }
            self.busy = false
            self.appendLog(result.hasPrefix("授权失败") ? result : "服务已停止")
            self.refresh()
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

    private func performUpdates(_ items: [UpdateItem], index: Int = 0) {
        guard index < items.count else {
            appendLog("✓ payload 更新完成")
            refresh()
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
            self.performUpdates(items, index: index + 1)
        }
    }

    func send(_ item: PayloadItem) {
        appendLog("▶ 发送 \(item.id) → \(ps5IP):9021 …")
        runHelper(["send", item.fileName, "--ps5", ps5IP, "--root", rootDir.path]) { [weak self] out in
            guard let self = self else { return }
            self.appendLog(out.isEmpty ? "\(item.id) 已发送" : out)
        }
    }

    func sendAll() {
        guard !payloads.isEmpty else { return }
        appendLog("▶ 按软件顺序发送 \(payloads.count) 个 payload → \(ps5IP):9021 …")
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
                        rulesSection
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
            Text("（随 App 自动启停）").font(.caption).foregroundStyle(.secondary)
            Spacer()
            if ctrl.running {
                Button("停止服务") { ctrl.stopServer() }.disabled(ctrl.busy)
            } else {
                Button("手动启动") { ctrl.startServer() }
                    .buttonStyle(.borderedProminent).disabled(ctrl.busy)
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
            Text("主 DNS：\(ctrl.hostIP)（副 DNS 留空）→ 打开「用户指南」即自动运行 elnino")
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
            }
            Text("注入流程跑完后按手柄 R2，将按下方列表顺序自动发送")
                .font(.caption2).foregroundStyle(.secondary)
            ForEach(Array(ctrl.payloads.enumerated()), id: \.element.id) { index, item in
                HStack {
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
                    Button("发送") { ctrl.send(item) }
                        .font(.caption).disabled(ctrl.busy)
                }
                .padding(.horizontal, 10).padding(.vertical, 6)
                .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 8))
            }
            if ctrl.payloads.isEmpty {
                Text("缓存为空，点「校验 / 更新」或「导入 ELF」").font(.caption).foregroundStyle(.secondary)
            } else {
                HStack {
                    Spacer()
                    Button("按当前顺序全部发送") { ctrl.sendAll() }
                        .font(.caption).disabled(ctrl.busy)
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
window.makeKeyAndOrderFront(nil)
NSApp.setActivationPolicy(.regular)
NSApp.activate(ignoringOtherApps: true)
NSApp.run()
