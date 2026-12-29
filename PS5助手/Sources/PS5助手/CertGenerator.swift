import Foundation
import Security
import Darwin

enum CertGenerator {
    static let password = "elnino"

    static func ensureP12(at p12URL: URL, hostIP: String) throws -> URL {
        let dir0 = p12URL.deletingLastPathComponent()
        if FileManager.default.fileExists(atPath: p12URL.path), isUsableSelfSigned(at: dir0) {
            return p12URL
        }
        if FileManager.default.fileExists(atPath: p12URL.path) {
            print("现有证书不可用（非自签叶证书 / 已过期），重新生成: \(p12URL.path)")
        }
        try FileManager.default.createDirectory(at: p12URL.deletingLastPathComponent(), withIntermediateDirectories: true)
        let dir = p12URL.deletingLastPathComponent()
        let keyURL = dir.appendingPathComponent("key.pem")
        let certURL = dir.appendingPathComponent("cert.pem")
        let san = [
            "DNS:manuals.playstation.net",
            "DNS:manuals.playstation.com",
            "DNS:*.manuals.playstation.net",
            "DNS:*.manuals.playstation.com",
            "DNS:api.steampowered.com",
            "DNS:localhost",
            "IP:\(hostIP)",
            "IP:127.0.0.1"
        ].joined(separator: ",")

        // macOS Security.framework 对 EC p12 的 SecPKCS12Import 会崩溃，使用 RSA 2048。
        let openssl = FileManager.default.isExecutableFile(atPath: "/opt/homebrew/bin/openssl")
            ? "/opt/homebrew/bin/openssl" : "/usr/bin/openssl"
        try run(openssl, [
            "req", "-x509", "-newkey", "rsa:2048",
            "-nodes", "-keyout", keyURL.path, "-out", certURL.path,
            "-days", "3650", "-subj", "/CN=manuals.playstation.net",
            "-addext", "subjectAltName=\(san)"
        ])
        try run(openssl, [
            "pkcs12", "-export", "-out", p12URL.path,
            "-inkey", keyURL.path, "-in", certURL.path,
            "-passout", "pass:\(password)",
            "-keypbe", "AES-256-CBC", "-certpbe", "AES-256-CBC", "-macalg", "sha256"
        ])
        print("已生成自签证书：\(p12URL.path)（SAN 含 manuals.playstation.net / \(hostIP)）")
        return p12URL
    }

    private static func opensslPath() -> String {
        FileManager.default.isExecutableFile(atPath: "/opt/homebrew/bin/openssl")
            ? "/opt/homebrew/bin/openssl" : "/usr/bin/openssl"
    }

    /// 检查现有 cert.pem 能否被 PS5 接受：
    /// 必须是自签叶证书（issuer == subject）。PS5 用户指南对自签证书放行，
    /// 但遇到「本地 CA 签发、CA 本身不被信任」的证书链会直接拒绝握手
    /// （日志：NWError -9831 - unknown Cert Authority），导致用户指南「无法连接服务器」。
    private static func isUsableSelfSigned(at dir: URL) -> Bool {
        let certURL = dir.appendingPathComponent("cert.pem")
        guard FileManager.default.fileExists(atPath: certURL.path) else { return false }
        let openssl = opensslPath()
        guard let (sCode, subject) = try? runChecked(openssl, ["x509", "-in", certURL.path, "-noout", "-subject_hash"]), sCode == 0,
              let (iCode, issuer) = try? runChecked(openssl, ["x509", "-in", certURL.path, "-noout", "-issuer_hash"]), iCode == 0 else {
            return false
        }
        let s = subject.trimmingCharacters(in: .whitespacesAndNewlines)
        let i = issuer.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty, s == i else {
            print("⚠ 现有证书不是自签叶证书（issuer=\(i) subject=\(s)），PS5 会拒绝，需重新生成")
            return false
        }
        // 至少还剩 30 天有效期
        if let (cCode, _) = try? runChecked(openssl, ["x509", "-in", certURL.path, "-noout", "-checkend", "2592000"]), cCode != 0 {
            print("⚠ 现有证书即将过期，重新生成")
            return false
        }
        return true
    }

    private static func runChecked(_ executable: String, _ arguments: [String]) throws -> (Int32, String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        let pipe = Pipe()
        process.standardError = FileHandle.nullDevice
        process.standardOutput = pipe
        try process.run()
        process.waitUntilExit()
        let output = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        return (process.terminationStatus, output)
    }

    static func identity(fromP12 url: URL) throws -> SecIdentity {
        let data = try Data(contentsOf: url)
        // 把 p12 导入一个自建并立即解锁的临时 keychain。
        // 直接用默认钥匙串导入时，在系统级 launchd 守护进程（root、无登录会话）里会导入成功但
        // TLS 握手阶段取不到私钥（NWError -9858），PS5 自然连不上。
        let kcURL = url.deletingLastPathComponent().appendingPathComponent("elnino-tls.keychain-db")
        let kcPath = kcURL.path
        unlink(kcPath)
        let kcPass = "elnino-\(getpid())"
        var keychain: SecKeychain?
        let createStatus = SecKeychainCreate(kcPath, UInt32(kcPass.utf8.count), kcPass, false, nil, &keychain)
        var options: [String: Any] = [kSecImportExportPassphrase as String: password]
        if createStatus == errSecSuccess, let keychain = keychain {
            SecKeychainUnlock(keychain, UInt32(kcPass.utf8.count), kcPass, true)
            options[kSecImportExportKeychain as String] = keychain
        } else {
            print("⚠ 临时 keychain 创建失败(\(createStatus))，回退默认钥匙串导入")
        }
        var rawItems: CFArray?
        let status = SecPKCS12Import(data as CFData, options as CFDictionary, &rawItems)
        guard status == errSecSuccess,
              let items = rawItems as? [[String: Any]],
              let first = items.first,
              let rawIdentity = first[kSecImportItemIdentity as String] else {
            throw NSError(domain: "CertGenerator", code: Int(status), userInfo: [NSLocalizedDescriptionKey: "无法从 p12 读取身份，请删除 \(url.path) 重新生成"])
        }
        return rawIdentity as! SecIdentity
    }

    @discardableResult
    private static func run(_ executable: String, _ arguments: [String]) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        let pipe = Pipe()
        process.standardError = pipe
        process.standardOutput = pipe
        try process.run()
        process.waitUntilExit()
        let output = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        guard process.terminationStatus == 0 else {
            throw NSError(domain: "CertGenerator", code: Int(process.terminationStatus), userInfo: [NSLocalizedDescriptionKey: "\(executable) 失败: \(output.trimmingCharacters(in: .whitespacesAndNewlines))"])
        }
        return output
    }
}
