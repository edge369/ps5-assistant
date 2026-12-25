import Foundation

/// 手柄 R2 触发的按顺序 payload 发送器。
/// PS5 页面在 elfldr 9021 就绪后等待 R2，按下后请求本机 HTTPS /r2-trigger，
/// 这里按软件界面里的排序依次向 PS5 推送 ELF。
enum R2Trigger {
    private static let lock = NSLock()
    private static var firing = false

    /// ps5-ip.txt 位于 elnino 根目录的上一级；serve 以 root 运行，必须从 --root 推导，
    /// 否则 applicationSupportDirectory 会指向 /var/root 而读不到界面里保存的 PS5 IP。
    static func ps5IPURL(root: URL? = nil) -> URL {
        if let root = root {
            return root.deletingLastPathComponent().appendingPathComponent("ps5-ip.txt")
        }
        return FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("PS5助手/ps5-ip.txt")
    }

    static func currentPS5IP(root: URL? = nil) -> String {
        let text = (try? String(contentsOf: ps5IPURL(root: root)))?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return text.isEmpty ? "192.168.1.8" : text
    }

    static func fire(root: URL, orderURL: URL? = nil,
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
            let host = currentPS5IP(root: root)
            let files = PayloadCatalog.orderedFiles(root: root, orderURL: orderURL)
            log("🎮 收到手柄 R2 触发 → 按软件顺序发送 \(files.count) 个 payload 到 \(host):9021")
            guard !files.isEmpty else {
                log("⚠ 没有可发送的 ELF，先校验更新或导入")
                return
            }
            for (index, file) in files.enumerated() {
                if index > 0 {
                    // 上一个 payload 若为 kstuff / HEN 类，需要等内核补丁安装（或内置服务就绪并重启 elfldr）
                    // 完成后再发下一个；实测 1 秒后紧接着发 pldmgr / ShadowMount+ 会导致 PS5 内核 panic 重启。
                    let (delay, reason) = delayAfterSending(files[index - 1].lastPathComponent)
                    log("⏱ 等待 \(Int(delay)) 秒（\(reason)）…")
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
            }
            log("✅ R2 顺序发送完成")
        }
    }

    /// 上一个 payload 发送后到下一个 payload 之间的等待时间与原因。
    static func delayAfterSending(_ name: String) -> (TimeInterval, String) {
        let lower = name.lowercased()
        if lower.contains("kstuff") || lower.contains("elkernino") {
            return (15.0, "等待 kstuff 安装 FPKG 补丁（约 15 秒，过早连发会崩溃）")
        }
        if lower.contains("hen") {
            return (10.0, "等待 HEN 加载 kstuff 并重启 elfldr")
        }
        return (1.0, "等待 elfldr 就绪")
    }
}
