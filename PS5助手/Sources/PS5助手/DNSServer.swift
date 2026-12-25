import Foundation
import Darwin

final class DNSServer {
    let port: UInt16
    let upstream: String
    let logPath: String?
    private let rulesLock = NSLock()
    private var currentRules: RuleEngine
    private let logLock = NSLock()
    private var fd: Int32 = -1
    private var running = false

    init(port: UInt16, rules: RuleEngine, upstream: String, logPath: String?) {
        self.port = port
        self.currentRules = rules
        self.upstream = upstream
        self.logPath = logPath
    }

    var rules: RuleEngine {
        get { rulesLock.lock(); defer { rulesLock.unlock() }; return currentRules }
        set { updateRules(newValue) }
    }

    func updateRules(_ rules: RuleEngine) {
        rulesLock.lock()
        currentRules = rules
        rulesLock.unlock()
        log("规则已热更新: HIJACK \(rules.hostMatches.joined(separator: ",")) | BLOCK \(rules.blockMatches.joined(separator: ",")) | ALLOW \(rules.allowMatches.joined(separator: ","))")
    }

    func start() throws {
        fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { throw NSError(domain: "socket", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: String(cString: strerror(errno))]) }

        var reuse: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_addr.s_addr = INADDR_ANY.bigEndian

        let bindResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindResult == 0 else {
            let msg = String(cString: strerror(errno))
            close(fd)
            fd = -1
            throw NSError(domain: "bind", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "\(msg)（端口 \(port) 需要 root 权限或被占用，请尝试 sudo）"])
        }

        running = true
        log("DNS 监听 0.0.0.0:\(port)  上游 \(upstream)  本地劫持 IP \(rules.localIP)  阻断模式 \(rules.blockMode.rawValue)")

        var buffer = [UInt8](repeating: 0, count: 4096)
        while running {
            var client = sockaddr_in()
            var clientLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let received = buffer.withUnsafeMutableBytes { buf in
                withUnsafeMutablePointer(to: &client) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                        recvfrom(fd, buf.baseAddress!, buf.count, 0, sockPtr, &clientLen)
                    }
                }
            }
            guard received > 0 else {
                if errno == EINTR { continue }
                break
            }
            let packet = Data(buffer[0..<received])
            let clientAddress = inet_ntoa(client.sin_addr).map { String(cString: $0) } ?? "?"
            let clientPort = UInt16(bigEndian: client.sin_port)
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.handle(packet, from: clientAddress, port: clientPort)
            }
        }
        if fd >= 0 { close(fd); fd = -1 }
    }

    func stop() {
        running = false
        if fd >= 0 { shutdown(fd, SHUT_RDWR); close(fd); fd = -1 }
    }

    private func handle(_ packet: Data, from clientIP: String, port: UInt16) {
        guard let query = try? DNSMessage.parse(packet) else { return }
        let q = query.question
        let snapshot = rules
        let action = snapshot.action(for: q.name)
        var response: Data?

        if let local = snapshot.respond(to: query) {
            response = local
        } else if let upstreamResponse = DNSWire.exchange(packet, server: upstream, timeout: 2.5) {
            response = upstreamResponse
        } else {
            response = DNSMessage.nxdomain(id: query.id, question: q)
        }

        guard let reply = response else { return }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &addr.sin_addr) { inet_pton(AF_INET, clientIP, $0) }

        _ = reply.withUnsafeBytes { buf in
            withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    sendto(fd, buf.baseAddress!, buf.count, 0, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        log("\(clientIP)  \(q.name)  \(typeName(q.qtype))  \(action)")
    }

    private func typeName(_ qtype: UInt16) -> String {
        switch qtype {
        case 1: return "A"
        case 28: return "AAAA"
        case 5: return "CNAME"
        case 15: return "MX"
        case 33: return "SRV"
        case 65: return "HTTPS"
        default: return "TYPE(\(qtype))"
        }
    }

    func log(_ message: String) {
        let line = "[\(ISO8601DateFormatter().string(from: Date()))] \(message)"
        logLock.lock()
        defer { logLock.unlock() }
        print(line)
        fflush(stdout)
        if let logPath = logPath {
            if let handle = FileHandle(forWritingAtPath: logPath) {
                handle.seekToEndOfFile()
                handle.write(Data((line + "\n").utf8))
                handle.closeFile()
            } else {
                try? (line + "\n").write(toFile: logPath, atomically: true, encoding: .utf8)
            }
        }
    }
}
