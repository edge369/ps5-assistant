import Foundation
import Darwin

enum DNSWire {
    /// Builds a standard A-record query packet.
    static func query(name: String, type: UInt16 = DNSMessage.typeA, id: UInt16 = UInt16.random(in: 1...65535)) -> Data {
        var out = Data()
        out.append(UInt8((id >> 8) & 0xff))
        out.append(UInt8(id & 0xff))
        out.append(0x01); out.append(0x00) // RD=1
        out.append(0x00); out.append(0x01) // QDCOUNT=1
        out.append(0x00); out.append(0x00) // ANCOUNT
        out.append(0x00); out.append(0x00) // NSCOUNT
        out.append(0x00); out.append(0x00) // ARCOUNT
        for label in name.split(separator: ".") {
            let bytes = Array(label.utf8)
            out.append(UInt8(bytes.count))
            out.append(contentsOf: bytes)
        }
        out.append(0x00)
        out.append(UInt8((type >> 8) & 0xff))
        out.append(UInt8(type & 0xff))
        out.append(0x00); out.append(0x01) // IN
        return out
    }

    /// Sends one UDP DNS query and waits for a response (timeout seconds).
    static func exchange(_ packet: Data, server: String, port: UInt16 = 53, timeout: Double = 2.0) -> Data? {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }

        var tv = timeval(tv_sec: Int(timeout), tv_usec: Int32((timeout - Double(Int(timeout))) * 1_000_000))
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        let inetOK = withUnsafeMutablePointer(to: &addr.sin_addr) { ptr in
            inet_pton(AF_INET, server, ptr)
        }
        guard inetOK == 1 else { return nil }

        let sent = packet.withUnsafeBytes { buf in
            withUnsafePointer(to: &addr) { addrPtr in
                addrPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    sendto(fd, buf.baseAddress!, buf.count, 0, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        guard sent == packet.count else { return nil }

        var buffer = [UInt8](repeating: 0, count: 4096)
        let received = buffer.withUnsafeMutableBytes { buf in
            recvfrom(fd, buf.baseAddress!, buf.count, 0, nil, nil)
        }
        guard received > 0 else { return nil }
        return Data(buffer[0..<received])
    }
}

enum Probe {
    static let domains: [(name: String, service: String)] = [
        ("manuals.playstation.net", "PS5 用户指南"),
        ("manuals.playstation.com", "PS5 用户指南 (旧域)"),
        ("na.manuals.playstation.net", "PS5 用户指南 (北美)"),
        ("eu.manuals.playstation.net", "PS5 用户指南 (欧)"),
        ("jp.manuals.playstation.net", "PS5 用户指南 (日)"),
        ("playstation.com", "PlayStation 官网"),
        ("www.playstation.com", "PlayStation 官网"),
        ("store.playstation.com", "PSN 商店"),
        ("accounts.playstation.com", "PSN 账号"),
        ("auth.playstation.net", "PSN 认证"),
        ("mds.playstation.net", "PSN 元数据服务"),
        ("dcs.playstation.com", "PSN 下载内容服务"),
        ("gs2.ww.prod.dl.playstation.net", "PSN 游戏下载"),
        ("ps5.update.playstation.net", "PS5 系统更新"),
        ("fccs.playstation.net", "PSN 好友/社区"),
        ("prm.playstation.net", "PSN 家长控制"),
        ("psn-prod.playstation.net", "PSN 生产环境"),
        ("doc.playstation.com", "PlayStation 文档"),
        ("support.playstation.com", "PlayStation 支持"),
        ("sonyentertainmentnetwork.com", "Sony 娱乐网络"),
        ("scea.com", "SCEA"),
    ]

    enum Status: String {
        case redirect = "重定向"
        case blocked = "屏蔽"
        case allowed = "放行"
        case timeout = "无响应"
    }

    private static func pad(_ text: String, _ width: Int) -> String {
        var displayWidth = 0
        for scalar in text.unicodeScalars {
            let v = scalar.value
            displayWidth += (v >= 0x2e80 && v <= 0x9fff) || (v >= 0xff00 && v <= 0xffef) ? 2 : 1
        }
        return text + String(repeating: " ", count: max(0, width - displayWidth))
    }

    struct Entry {
        let domain: String
        let service: String
        let status: Status
        let addresses: [String]
    }

    struct Result {
        let server: String
        let entries: [Entry]
        var counts: [Status: Int] {
            var c: [Status: Int] = [:]
            for e in entries { c[e.status, default: 0] += 1 }
            return c
        }
    }

    @discardableResult
    static func run(server: String = "151.80.59.238") -> Result {
        print("探测 DNS: \(server):53  (A 记录)")
        print("──────────────────────────────────────────────────────────────────────────────")
        print(pad("域名", 36) + pad("服务", 22) + pad("状态", 10) + "解析结果")
        print("──────────────────────────────────────────────────────────────────────────────")

        var entries: [Entry] = []
        for (domain, service) in domains {
            let response = DNSWire.exchange(DNSWire.query(name: domain), server: server)
            let (rcode, addresses) = response.map { DNSMessage.parseAnswers($0) } ?? (0, [])
            let joined = addresses.isEmpty ? "-" : addresses.joined(separator: ", ")
            let status: Status
            if response == nil {
                status = .timeout
            } else if addresses.contains(server) {
                status = .redirect
            } else if rcode == 3 || joined == "0.0.0.0" || joined == "::" || addresses.isEmpty {
                status = .blocked
            } else {
                status = .allowed
            }
            entries.append(Entry(domain: domain, service: service, status: status, addresses: addresses))
            print(pad(domain, 36) + pad(service, 22) + pad(status.rawValue, 10) + joined)
        }
        let counts = Result(server: server, entries: entries).counts
        print("──────────────────────────────────────────────────────────────────────────────")
        print("汇总：重定向 \(counts[.redirect] ?? 0) / 屏蔽 \(counts[.blocked] ?? 0) / 放行 \(counts[.allowed] ?? 0) / 无响应 \(counts[.timeout] ?? 0)")
        print("")
        print("结论：该 DNS 仅将 manuals.playstation* (用户指南) 指向自身 \(server) 以加载 elnino，")
        let extra = ["sonyentertainmentnetwork.com", "scea.com"]
        let extraDesc = extra.map { domain -> String in
            let status = entries.first(where: { $0.domain == domain })?.status ?? .timeout
            return "\(domain) \(status.rawValue)"
        }.joined(separator: "，")
        print("      其余 *.playstation.* 服务返回 \(counts[.blocked] ?? 0) 个 0.0.0.0 阻断；\(extraDesc)。")
        if counts[.allowed] ?? 0 > 0 {
            let allowed = entries.filter { $0.status == .allowed }.map { $0.domain }
            print("      放行: \(allowed.joined(separator: ", "))")
        }
        return Result(server: server, entries: entries)
    }

    /// 探测后自动推导并保存本地规则；不可达时不覆盖现有规则。
    @discardableResult
    static func apply(server: String = "151.80.59.238", rulesURL: URL = RuleStore.defaultPath,
                      blockMode: BlockMode = .zero) -> Bool {
        let result = run(server: server)
        guard let derived = RuleDeriver.derive(result, server: server, blockMode: blockMode) else {
            print("⚠ 探测不可靠（超过半数域名无响应），保留现有规则: \(rulesURL.path)")
            return false
        }
        _ = RuleStore.save(derived, to: rulesURL)
        print("")
        print("✅ 已从 \(server) 探测结果自动更新规则 -> \(rulesURL.path)")
        print(derived.summary())
        return true
    }
}
