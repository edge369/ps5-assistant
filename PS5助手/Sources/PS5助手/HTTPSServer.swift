import Foundation
import Network
import Security

final class HTTPSServer {
    let root: URL
    let port: UInt16
    let identity: SecIdentity
    private let log: (String) -> Void
    private let onR2Trigger: (() -> Void)?
    private var listener: NWListener?
    private let queue = DispatchQueue(label: "elnino.https", attributes: .concurrent)

    private static let mime: [String: String] = [
        ".css": "text/css; charset=utf-8",
        ".elf": "application/octet-stream",
        ".html": "text/html; charset=utf-8",
        ".js": "text/javascript; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".png": "image/png",
        ".svg": "image/svg+xml",
        ".txt": "text/plain; charset=utf-8",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg"
    ]

    init(root: URL, port: UInt16, identity: SecIdentity, log: @escaping (String) -> Void,
         onR2Trigger: (() -> Void)? = nil) {
        self.root = root.standardizedFileURL
        self.port = port
        self.identity = identity
        self.log = log
        self.onR2Trigger = onR2Trigger
    }

    func start() throws {
        let tlsOptions = NWProtocolTLS.Options()
        guard let secIdentity = sec_identity_create(identity) else {
            throw NSError(domain: "HTTPSServer", code: -1, userInfo: [NSLocalizedDescriptionKey: "无法创建 TLS identity"])
        }
        sec_protocol_options_set_local_identity(tlsOptions.securityProtocolOptions, secIdentity)
        let parameters = NWParameters(tls: tlsOptions)
        let newListener = try NWListener(using: parameters, on: NWEndpoint.Port(integerLiteral: port))
        newListener.newConnectionHandler = { [weak self] connection in
            self?.handle(connection)
        }
        newListener.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                self?.log("HTTPS 监听 0.0.0.0:\(self?.port ?? 0)  根目录 \(self?.root.path ?? "")")
            case .failed(let error):
                self?.log("HTTPS 失败: \(error.localizedDescription)（端口 \(self?.port ?? 0) 需要 root 权限或被占用）")
            default:
                self?.log("HTTPS 状态: \(state)")
            }
        }
        log("HTTPS 启动中，端口 \(port)")
        newListener.start(queue: queue)
        listener = newListener
    }

    func stop() {
        listener?.cancel()
        listener = nil
    }

    /// 启动后本机自检：确认 TLS 真的能握手并返回首页，尽早暴露证书/钥匙串/权限问题
    func selfCheck() {
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, _, complete in
            complete(true)
        }, DispatchQueue.global())
        let params = NWParameters(tls: tls)
        let conn = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port) ?? 443, using: params)
        let done = DispatchSemaphore(value: 0)
        let lock = NSLock()
        var result = "超时"
        var finished = false
        func finish(_ value: String) {
            lock.lock()
            defer { lock.unlock() }
            if !finished { finished = true; result = value; done.signal() }
        }
        conn.stateUpdateHandler = { state in
            switch state {
            case .ready:
                let req = "GET / HTTP/1.1\r\nHost: manuals.playstation.net\r\nConnection: close\r\n\r\n"
                conn.send(content: Data(req.utf8), completion: .contentProcessed { _ in })
            case .failed(let error):
                finish(error.localizedDescription)
            default:
                break
            }
        }
        conn.start(queue: .global())
        conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, _, error in
            if let data = data, let text = String(data: data, encoding: .utf8), text.hasPrefix("HTTP/1.1 200") {
                finish("OK")
            } else if let error = error {
                finish(error.localizedDescription)
            } else {
                finish("响应异常")
            }
        }
        _ = done.wait(timeout: .now() + 5)
        conn.cancel()
        if result == "OK" {
            log("✓ HTTPS 自检通过（本机 TLS 握手 + 首页 200）")
        } else {
            log("⚠ HTTPS 自检失败: \(result)（此时 PS5 会提示无法连接服务器）")
        }
    }

    private func handle(_ connection: NWConnection) {
        connection.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed(let error):
                self?.log("HTTPS 连接失败: \(error.localizedDescription)")
            case .waiting(let error):
                self?.log("HTTPS 连接等待: \(error.localizedDescription)")
            default:
                break
            }
        }
        connection.start(queue: queue)
        receiveRequest(connection, buffer: Data())
    }

    private func receiveRequest(_ connection: NWConnection, buffer: Data) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] chunk, _, isComplete, error in
            guard let self = self else { return }
            var data = buffer
            if let chunk = chunk { data.append(chunk) }
            if let headerEnd = data.range(of: Data("\r\n\r\n".utf8)) {
                let head = String(decoding: data[..<headerEnd.lowerBound], as: UTF8.self)
                let body = data[headerEnd.upperBound...]
                let contentLength = head.split(separator: "\r\n").dropFirst()
                    .first { $0.lowercased().hasPrefix("content-length:") }
                    .flatMap { Int($0.split(separator: ":", maxSplits: 1).last?.trimmingCharacters(in: .whitespaces) ?? "") } ?? 0
                if body.count < contentLength {
                    if isComplete || error != nil {
                        self.log("HTTPS 请求体不完整（\(body.count)/\(contentLength)）")
                        connection.cancel()
                        return
                    }
                    self.receiveRequest(connection, buffer: data)
                    return
                }
                self.respond(head: head, body: body, connection: connection)
                return
            }
            if isComplete || error != nil || data.count > 131072 {
                let reason = error.map { "\($0.localizedDescription)" } ?? "0 字节或未收完请求头"
                self.log("HTTPS 连接中断（未收到完整请求，可能是 TLS 握手失败或连接被中断）: \(reason)")
                connection.cancel()
                return
            }
            self.receiveRequest(connection, buffer: data)
        }
    }

    private func respond(head: String, body: Data, connection: NWConnection) {
        let lines = head.split(separator: "\r\n", omittingEmptySubsequences: false)
        let requestLine = lines.first.map(String.init) ?? ""
        let parts = requestLine.split(separator: " ")
        let method = parts.count >= 1 ? String(parts[0]) : ""
        let rawTarget = parts.count >= 2 ? String(parts[1]) : "/"

        guard let targetURL = URL(string: rawTarget, relativeTo: URL(string: "https://localhost")),
              let pathname = targetURL.path.removingPercentEncoding else {
            log("\(method) \(rawTarget) 400")
            send("HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request", on: connection)
            return
        }

        if pathname == "/r2-trigger" && (method == "POST" || method == "GET") {
            log("🎮 R2 触发请求 \(method) /r2-trigger")
            send("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 2\r\nCache-Control: no-store\r\nConnection: close\r\n\r\nOK", on: connection)
            onR2Trigger?()
            return
        }
        if method == "POST" && pathname.hasPrefix("/beacon/") {
            let tag = String(pathname.dropFirst("/beacon/".count))
            let text = String(decoding: body.prefix(400), as: UTF8.self)
                .replacingOccurrences(of: "\n", with: " ")
            log("🧭 \(tag) \(text)")
            send("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", on: connection)
            return
        }
        if method == "POST" {
            log("POST \(pathname) \(body.count)")
            send("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", on: connection)
            return
        }
        guard method == "GET" || method == "HEAD" else {
            log("\(method) \(pathname) 405")
            send("HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 17\r\nConnection: close\r\n\r\nmethod not allowed", on: connection)
            return
        }

        guard let file = resolveFile(pathname) else {
            log("\(method) \(pathname) 404")
            send("HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found", on: connection)
            return
        }

        let size = (try? FileManager.default.attributesOfItem(atPath: file.path)[.size] as? NSNumber)?.intValue ?? 0
        let ext = (file.pathExtension as NSString).lowercased
        let contentType = file.lastPathComponent == "index.html"
            ? "text/html; charset=utf-8"
            : (Self.mime["." + ext] ?? "application/octet-stream")
        let header = "HTTP/1.1 200 OK\r\nContent-Type: \(contentType)\r\nContent-Length: \(size)\r\nCache-Control: no-store\r\nPragma: no-cache\r\nExpires: 0\r\nConnection: close\r\n\r\n"
        log("\(method) \(pathname) 200 \(file.lastPathComponent)")

        if method == "HEAD" || size == 0 {
            send(header, on: connection)
            return
        }
        let payload = (try? Data(contentsOf: file)) ?? Data()
        send(header, data: payload, on: connection)
    }

    private func send(_ text: String, on connection: NWConnection) {
        send(text, data: nil, on: connection)
    }

    private func send(_ header: String, data: Data?, on connection: NWConnection) {
        var payload = Data(header.utf8)
        if let data = data { payload.append(data) }
        // Mark the response as the final message and close only after the
        // transport has processed it. Sending with the default message context
        // and cancelling immediately can tear the connection down before a large
        // body (e.g. the 680 KB boot.fast.js) is flushed, making the PS5 browser
        // fire script.onerror ("Failed to load script") even though the server
        // logged 200.
        connection.send(content: payload, contentContext: .finalMessage, isComplete: true,
                        completion: .contentProcessed { _ in
            connection.cancel()
        })
    }

    /// Mirrors elnino/tools/host.js resolveFile(): maps manuals.playstation.net
    /// document URLs onto the repository root.
    private func resolveFile(_ pathname: String) -> URL? {
        if pathname.hasPrefix("/payloads/") {
            let name = String(pathname.dropFirst("/payloads/".count))
            guard !name.contains("/") && !name.contains("..") && !name.isEmpty else { return nil }
            let file = root.appendingPathComponent("payloads-cache").appendingPathComponent(name).standardizedFileURL
            return FileManager.default.fileExists(atPath: file.path) ? file : nil
        }
        let stripped = pathname.replacingOccurrences(
            of: "^/document/[^/]+/ps5",
            with: "/document/en/ps5",
            options: .regularExpression
        )
        var candidates: [String] = []
        if stripped.hasPrefix("/document/") {
            candidates.append(stripped)
            candidates.append(String(stripped.dropFirst("/document/".count)))
        } else {
            candidates.append(stripped)
        }
        let shortPath = stripped.replacingOccurrences(of: "^/document/en/ps5(?=/|$)", with: "", options: .regularExpression)
        candidates.append(shortPath.isEmpty ? "/" : shortPath)

        for candidate in candidates {
            let resolved = root.appendingPathComponent(candidate).standardizedFileURL
            guard resolved == root || resolved.path.hasPrefix(root.path + "/") else { continue }
            var isDir: ObjCBool = false
            guard FileManager.default.fileExists(atPath: resolved.path, isDirectory: &isDir) else { continue }
            if !isDir.boolValue { return resolved }
            let index = resolved.appendingPathComponent("index.html")
            if FileManager.default.fileExists(atPath: index.path) { return index }
        }
        return nil
    }
}
