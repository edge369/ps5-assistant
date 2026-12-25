import Foundation

enum BlockMode: String {
    case zero      // 0.0.0.0，与 45.56.67.85 行为一致
    case nxdomain  // NXDOMAIN，与 elnino/tools/host.js 行为一致
}

enum DNSAction: CustomStringConvertible {
    case hijack(String)   // 指向本地 HTTPS 服务 IP
    case block
    case forward

    var description: String {
        switch self {
        case .hijack(let ip): return "HIJACK -> \(ip)"
        case .block: return "BLOCK"
        case .forward: return "FORWARD"
        }
    }
}

struct RuleEngine {
    let hostMatches: [String]
    let blockMatches: [String]
    let allowMatches: [String]
    let localIP: String
    let blockMode: BlockMode

    static let `default` = RuleEngine(
        hostMatches: ["manuals.playstation"],
        blockMatches: ["playstation", "sonyentertainmentnetwork", "scea"],
        allowMatches: ["sonyentertainmentnetwork.com", "scea.com"],
        localIP: "127.0.0.1",
        blockMode: .zero
    )

    func action(for domain: String) -> DNSAction {
        if allowMatches.contains(where: { domain == $0 || domain.hasSuffix(".\($0)") }) {
            return .forward
        }
        if hostMatches.contains(where: { domain.contains($0) }) {
            return .hijack(localIP)
        }
        if blockMatches.contains(where: { domain.contains($0) }) {
            return .block
        }
        return .forward
    }

    func respond(to query: DNSQuery) -> Data? {
        guard DNSMessage.isStandardQuery(query) else { return nil }
        let q = query.question
        switch action(for: q.name) {
        case .hijack(let ip):
            if q.qtype == DNSMessage.typeA {
                return DNSMessage.answerA(id: query.id, question: q, ipv4: ip)
            }
            if q.qtype == DNSMessage.typeAAAA {
                return DNSMessage.answerAAAAZero(id: query.id, question: q)
            }
            return DNSMessage.noAnswer(id: query.id, question: q)
        case .block:
            switch blockMode {
            case .zero:
                if q.qtype == DNSMessage.typeA {
                    return DNSMessage.answerZeroA(id: query.id, question: q)
                }
                if q.qtype == DNSMessage.typeAAAA {
                    return DNSMessage.answerAAAAZero(id: query.id, question: q)
                }
            case .nxdomain:
                return DNSMessage.nxdomain(id: query.id, question: q)
            }
            return DNSMessage.noAnswer(id: query.id, question: q)
        case .forward:
            return nil
        }
    }
}
