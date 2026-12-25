import Foundation
import Security

enum CertGenerator {
    static let password = "elnino"

    static func ensureP12(at p12URL: URL, hostIP: String) throws -> URL {
        if FileManager.default.fileExists(atPath: p12URL.path) {
            return p12URL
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

    static func identity(fromP12 url: URL) throws -> SecIdentity {
        let data = try Data(contentsOf: url)
        let options: [String: Any] = [kSecImportExportPassphrase as String: password]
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
