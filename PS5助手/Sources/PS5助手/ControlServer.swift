import Foundation
import Darwin

/// 仅监听 127.0.0.1 的轻量控制通道，供 App 无提权地停止服务 / 热重载规则。
/// 请求格式: "QUIT <token>" / "RELOAD <token>" / "STATUS <token>"
final class ControlServer {
    let port: UInt16
    let token: String
    private let onQuit: () -> Void
    private let onReload: () -> Void
    private var fd: Int32 = -1
    private var running = false
    private let lock = NSLock()

    init(port: UInt16, token: String, onQuit: @escaping () -> Void, onReload: @escaping () -> Void) {
        self.port = port
        self.token = token
        self.onQuit = onQuit
        self.onReload = onReload
    }

    func start() throws {
        fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw NSError(domain: "control", code: Int(errno)) }
        var reuse: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")

        let bound = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0 else {
            let msg = String(cString: strerror(errno))
            close(fd); fd = -1
            throw NSError(domain: "control", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "控制端口绑定失败: \(msg)"])
        }
        guard listen(fd, 8) == 0 else { close(fd); fd = -1; throw NSError(domain: "control", code: Int(errno)) }

        running = true
        let thread = Thread { [weak self] in self?.acceptLoop() }
        thread.name = "elnino-control"
        thread.start()
    }

    func stop() {
        lock.lock()
        running = false
        let current = fd
        fd = -1
        lock.unlock()
        if current >= 0 { shutdown(current, SHUT_RDWR); close(current) }
    }

    private func acceptLoop() {
        while true {
            lock.lock()
            let listenFD = fd
            let shouldRun = running
            lock.unlock()
            guard shouldRun, listenFD >= 0 else { break }
            let client = accept(listenFD, nil, nil)
            guard client >= 0 else {
                if errno == EINTR { continue }
                break
            }
            var buf = [UInt8](repeating: 0, count: 512)
            let n = buf.withUnsafeMutableBytes { recv(client, $0.baseAddress!, $0.count, 0) }
            let line = n > 0 ? String(decoding: buf[0..<n], as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines) : ""
            let reply = handle(line)
            _ = reply.withCString { Darwin.send(client, $0, strlen($0), 0) }
            close(client)
        }
    }

    private func handle(_ line: String) -> String {
        let parts = line.split(separator: " ", maxSplits: 1).map(String.init)
        guard parts.count == 2, parts[1] == token else { return "ERR unauthorized\n" }
        switch parts[0] {
        case "QUIT":
            DispatchQueue.global(qos: .utility).async { [weak self] in self?.onQuit() }
            return "OK quitting\n"
        case "RELOAD":
            onReload()
            return "OK reloaded\n"
        case "STATUS":
            return "OK running\n"
        default:
            return "ERR unknown\n"
        }
    }

    /// 供客户端使用：向控制端口发送一条命令，返回响应文本。
    static func send(port: UInt16, token: String, command: String, timeout: Double = 1.5) -> String? {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var tv = timeval(tv_sec: Int(timeout), tv_usec: Int32((timeout - Double(Int(timeout))) * 1_000_000))
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let connected = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connected == 0 else { return nil }
        let message = "\(command) \(token)\n"
        let sent = message.withCString { Darwin.send(fd, $0, strlen($0), 0) }
        guard sent > 0 else { return nil }
        var buf = [UInt8](repeating: 0, count: 512)
        let n = buf.withUnsafeMutableBytes { recv(fd, $0.baseAddress!, $0.count, 0) }
        return n > 0 ? String(decoding: buf[0..<n], as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines) : nil
    }
}
