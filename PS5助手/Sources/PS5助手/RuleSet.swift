import Foundation

/// 可持久化的 DNS 规则集；来源可以是默认值，也可以由 probe 探测自动推导。
struct RuleSet: Codable {
    var hostMatches: [String]
    var blockMatches: [String]
    var allowMatches: [String]
    var blockMode: String
    var source: String
    var updatedAt: String

    static let defaultRules = RuleSet(
        hostMatches: ["manuals.playstation"],
        blockMatches: ["playstation", "sonyentertainmentnetwork", "scea"],
        allowMatches: ["sonyentertainmentnetwork.com", "scea.com"],
        blockMode: "zero",
        source: "default",
        updatedAt: ""
    )

    var mode: BlockMode { BlockMode(rawValue: blockMode) ?? .zero }

    func engine(localIP: String) -> RuleEngine {
        RuleEngine(
            hostMatches: hostMatches,
            blockMatches: blockMatches,
            allowMatches: allowMatches,
            localIP: localIP,
            blockMode: mode
        )
    }

    func summary() -> String {
        """
        规则来源: \(source)  |  更新: \(updatedAt.isEmpty ? "初始默认" : updatedAt)  |  阻断: \(mode.rawValue)
          重定向 (HIJACK -> Mac): \(hostMatches.joined(separator: ", "))
          放行   (FORWARD):       \(allowMatches.isEmpty ? "(无)" : allowMatches.joined(separator: ", "))
          阻断   (BLOCK):         \(blockMatches.joined(separator: ", "))
        """
    }
}

enum RuleStore {
    static let defaultPath: URL = {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        return appSupport.appendingPathComponent("PS5助手/rules.json")
    }()

    static func load(from url: URL = defaultPath) -> RuleSet? {
        guard let data = try? Data(contentsOf: url),
              let set = try? JSONDecoder().decode(RuleSet.self, from: data) else { return nil }
        return set
    }

    @discardableResult
    static func save(_ set: RuleSet, to url: URL = defaultPath) -> Bool {
        let fm = FileManager.default
        if let dir = url.parent {
            try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(set) else { return false }
        try? data.write(to: url, options: .atomic)
        return true
    }

    static func ensureDefault(at url: URL = defaultPath) -> RuleSet {
        if let existing = load(from: url) { return existing }
        let set = RuleSet.defaultRules
        save(set, to: url)
        return set
    }
}

extension URL {
    var parent: URL? { deletingLastPathComponent() }
}

/// 从探测结果自动归纳规则。
enum RuleDeriver {
    /// 求两个字符串的最长公共连续子串。
    private static func lcsOfTwo(_ a: String, _ b: String) -> String {
        let ac = Array(a), bc = Array(b)
        var prev = Array(repeating: 0, count: bc.count + 1)
        var best = ""
        for i in 1...ac.count {
            var curr = Array(repeating: 0, count: bc.count + 1)
            for j in 1...bc.count {
                if ac[i - 1] == bc[j - 1] {
                    curr[j] = prev[j - 1] + 1
                    if curr[j] > best.count {
                        best = String(ac[(i - curr[j])..<i])
                    }
                }
            }
            prev = curr
        }
        return best
    }

    /// 求一组字符串的最长公共连续子串，用于把同类域名归纳成一条模式。
    static func longestCommonSubstring(_ strings: [String]) -> String {
        guard var common = strings.first else { return "" }
        for s in strings.dropFirst() {
            common = lcsOfTwo(common, s)
            if common.isEmpty { break }
        }
        return common
    }

    static func derive(_ result: Probe.Result, server: String, blockMode: BlockMode = .zero) -> RuleSet? {
        // 如果超过一半域名无响应，说明探测不可靠，不覆盖现有规则
        let total = result.entries.count
        let timeoutCount = result.entries.filter { $0.status == .timeout }.count
        guard total > 0, timeoutCount < total / 2 else { return nil }

        let redirects = result.entries.filter { $0.status == .redirect }.map(\.domain)
        let blocked   = result.entries.filter { $0.status == .blocked }.map(\.domain)
        let allowed   = result.entries.filter { $0.status == .allowed }.map(\.domain)

        // 从同类域名中提取公共子串作为模式；过短或无公共子串则退化为完整域名列表
        func pattern(for domains: [String]) -> [String] {
            guard !domains.isEmpty else { return [] }
            let lcs = longestCommonSubstring(domains)
            let trimmed = lcs.trimmingCharacters(in: CharacterSet(charactersIn: "."))
            if trimmed.count >= 5, !trimmed.contains("..") {
                return [trimmed]
            }
            return domains
        }

        let hostMatches = pattern(for: redirects)
        let blockMatches = pattern(for: blocked)
        let allowMatches = allowed

        let now = ISO8601DateFormatter().string(from: Date())
        return RuleSet(
            hostMatches: hostMatches,
            blockMatches: blockMatches,
            allowMatches: allowMatches,
            blockMode: blockMode.rawValue,
            source: server,
            updatedAt: now
        )
    }
}
