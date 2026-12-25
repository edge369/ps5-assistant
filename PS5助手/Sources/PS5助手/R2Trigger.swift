import Foundation

/// 手柄 R2 触发的按顺序 payload 发送器。
/// PS5 页面在 elfldr 9021 就绪后等待 R2，按下后请求本机 HTTPS /r2-trigger，
/// 这里按软件界面里的排序依次向 PS5 推送 ELF。
enum R2Trigger {
    private static let lock = NSLock()
    private static var firing = false

    static let ps5IPURL: URL = {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("PS5助手/ps5-ip.txt")
    }()

    static func currentPS5IP() -> String {
        let text = (try? String(contentsOf: ps5IPURL))?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return text.isEmpty ? "192.168.1.8" : text
    }

    static func fire(root: URL, orderURL: URL = PayloadCatalog.defaultOrderURL(),
                     log: @escaping (String) -> Void) {
        lock.lock()
        if firing {
            lock.unlock()
            log("R2 触发重复，忽略（上一轮仍在发送）")
            return
        }
        firing = true
        lock.unlock()

        DispatchQueue.global(qos: .userInitiated).async {
            defer {
                lock.lock(); firing = false; lock.unlock()
            }
            let host = currentPS5IP()
            let files = PayloadCatalog.orderedFiles(root: root, orderURL: orderURL)
            log("🎮 收到手柄 R2 触发 → 按软件顺序发送 \(files.count) 个 payload 到 \(host):9021")
            guard !files.isEmpty else {
                log("⚠ 没有可发送的 ELF，先校验更新或导入")
                return
            }
            var previousWasHEN = false
            for (index, file) in files.enumerated() {
                if index > 0 {
                    // 若手动导入 HEN 类 payload，其解包加载内置服务并重启 elfldr 需要较长等待；
                    // 过快连发会报「没有 kstuff」，且 elfldr 重启窗口会导致下一个 ELF Connection refused。
                    let delay: TimeInterval = previousWasHEN ? 10.0 : 1.0
                    log("⏱ 等待 \(Int(delay)) 秒（\(previousWasHEN ? "等待 HEN 加载 kstuff 并重启 elfldr" : "等待 elfldr 就绪")）…")
                    Thread.sleep(forTimeInterval: delay)
                }
                let name = file.lastPathComponent
                for attempt in 1...2 {
                    do {
                        try PayloadCatalog.sendFile(root: root, filename: name,
                                                    ps5Host: host, log: log)
                        break
                    } catch {
                        if attempt == 1 {
                            log("↻ 发送 \(name) 失败，2 秒后重试: \(error.localizedDescription)")
                            Thread.sleep(forTimeInterval: 2.0)
                        } else {
                            log("✗ 发送 \(name) 失败: \(error.localizedDescription)")
                        }
                    }
                }
                previousWasHEN = name.lowercased().contains("hen")
            }
            log("✅ R2 顺序发送完成")
        }
    }
}
