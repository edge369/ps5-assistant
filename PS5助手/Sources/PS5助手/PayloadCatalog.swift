import Foundation
import Darwin
import CryptoKit

struct PayloadEntry {
    let id: String
    let filename: String
    let version: String
    let url: String
    let note: String
    let repo: String
    let assetName: String
    let sha256: String
}

/// 本地已更新的版本记录（payload-meta.json），覆盖默认清单里的 version / sha256 / url。
/// filename 为当前缓存文件名（带最新版本号，如 ElKerninoStuff-v0.2.0-kstuff.elf）；旧记录没有该字段时沿用默认文件名。
struct PayloadMeta: Codable {
    var version: String
    var sha256: String
    var url: String
    var assetName: String
    var filename: String?
}

enum PayloadCatalog {
    /// 默认 payload 缓存清单与默认发送顺序（ElKerninoStuff → OnionHEN → AIO-Activator → web-file-mgr → Payload Manager → ShadowMount+ → nanoDNS → ftpsrv → PS5Upload → ElNinoAutoloader）。
    /// OnionHEN 自身不加载 kstuff：启动前会用 mprotect 探测内核是否已可写可执行，未检测到 kstuff 就等待后退出，
    /// 因此必须先把 ElKerninoStuff(kstuff) 经 elfldr(9021) 发送到位，再发送 OnionHEN。
    /// OnionHEN 还要求 127.0.0.1:9021 已有 elfldr（elnino 自带），随后它会把私有 elfldr 推送到 9020。
    /// sha256 为发布资产哈希，下载与缓存校验都以此为准。
    static let defaults: [PayloadEntry] = [
        PayloadEntry(
            id: "ElKerninoStuff",
            filename: "ElKerninoStuff-v0.1.6-kstuff.elf",
            version: "v0.1.6",
            url: "https://github.com/Fenix46/kstuff-ng-14.xx/releases/download/v0.1.6/kstuff.elf",
            note: "14.xx kstuff（必须先于 OnionHEN 经 9021 elfldr 发送，OnionHEN 靠 mprotect 探测它是否就绪）",
            repo: "Fenix46/kstuff-ng-14.xx",
            assetName: "kstuff.elf",
            sha256: "d9fed3a5a854c1b8a4dc24e5ad69e7fe4b33e60bda374d710b49d60f53dc74b9"
        ),
        PayloadEntry(
            id: "OnionHEN",
            filename: "OnionHEN-v1.1.0.elf",
            version: "v1.1.0",
            url: "https://github.com/aydencharles/onionHEN/releases/download/v1.1.0/OnionHEN.elf",
            note: "HEN（需先加载 kstuff；经 9021 elfldr 启动，自带私有 elfldr 9020、工具箱注入）",
            repo: "aydencharles/onionHEN",
            assetName: "OnionHEN.elf",
            sha256: "a88f144b6b4b9c034ed54589be2193dcfa05c913f7391f5071ed78d5b5c36b67"
        ),
        PayloadEntry(
            id: "AIO-Activator",
            filename: "AIO-Activator.elf",
            version: "v2.2.0-14.xx",
            url: "https://github.com/KacperFR/Kacpers-PS5-Account-Activator/releases/download/v2.2.0-14.xx/AIO-Activator.elf",
            note: "离线账号激活 + NP 假登录（14.00–14.42 实测，针对当前前台用户；写 auth/account/config.dat 与注册表，重启生效）",
            repo: "KacperFR/Kacpers-PS5-Account-Activator",
            assetName: "AIO-Activator.elf",
            sha256: "5f325eab0167757ed85f38837d016158fd94c754f7879e47d01bc9f61abc20c0"
        ),
        PayloadEntry(
            id: "web-file-mgr",
            filename: "web-file-mgr-v1.18.elf",
            version: "v1.18",
            url: "https://github.com/owendswang/ps5-web-file-manager/releases/download/v1.18/web-file-mgr-v1.18.elf",
            note: "网页文件管理器（8888 端口）",
            repo: "owendswang/ps5-web-file-manager",
            assetName: "web-file-mgr-v1.18.elf",
            sha256: "256cea35bffa7e3135561af3dab61e6aa258e91ecd6b6b41348e9a5f382cd9f8"
        ),
        PayloadEntry(
            id: "Payload Manager",
            filename: "pldmgr_v0.6.6.elf",
            version: "v0.6.6",
            url: "https://github.com/itsPLK/ps5-payload-manager/releases/download/v0.6.6/pldmgr_v0.6.6.elf",
            note: "网页版 payload 管理器（导入 / 自动加载 / 进程管理）",
            repo: "itsPLK/ps5-payload-manager",
            assetName: "pldmgr_v0.6.6.elf",
            sha256: "43817f3d8bc7ab7fde0d38b042b16bd5593999ffca00cbcceef0d9efde087e43"
        ),
        PayloadEntry(
            id: "ShadowMount+",
            filename: "shadowmountplus.elf",
            version: "1.17beta13b",
            url: "https://github.com/drakmor/ShadowMountPlus/releases/download/1.17beta13b/shadowmountplus.elf",
            note: "游戏镜像自动挂载（依赖 kstuff，会等待 kstuff 就绪）",
            repo: "drakmor/ShadowMountPlus",
            assetName: "shadowmountplus.elf",
            sha256: "ae28a25402ffa3d11edf0de835aab052d2514ac7b1a4b0a50c38ddb853b5986e"
        ),
        PayloadEntry(
            id: "nanoDNS",
            filename: "nanodns-v0.4a.elf",
            version: "0.4a",
            url: "https://github.com/drakmor/nanoDNS/releases/download/0.4a/nanodns.elf",
            note: "DNS 代理（53 端口，配置 /data/nanodns/nanodns.ini）",
            repo: "drakmor/nanoDNS",
            assetName: "nanodns.elf",
            sha256: "9accb9763d126fd012eb75d870791d6ed104036424d63cefd7bbc37713b1f464"
        ),
        PayloadEntry(
            id: "ftpsrv",
            filename: "ftpsrv-ps5-v0.23.elf",
            version: "v0.23",
            url: "https://github.com/ps5-payload-dev/ftpsrv/releases/download/v0.23/ftpsrv-ps5.elf",
            note: "FTP 服务器（21/2121 端口）",
            repo: "ps5-payload-dev/ftpsrv",
            assetName: "ftpsrv-ps5.elf",
            sha256: "93a20d6279e41af4a3d7c5d19edfa7954711a30e6dee921f7a33f3e447ef2ab9"
        ),
        PayloadEntry(
            id: "PS5Upload",
            filename: "ps5upload-14.0.21.elf",
            version: "v14.0.21",
            url: "https://github.com/phantomptr/ps5upload/releases/download/v14.0.21/ps5upload-14.0.21.elf",
            note: "PS5Upload helper（9120 AVA1 传输/管理，9180 PS5 端网页 Minion；配电脑/手机端或自托管引擎）",
            repo: "phantomptr/ps5upload",
            assetName: "ps5upload-14.0.21.elf",
            sha256: "390b682c869a2cb849260e53b3c6bfdb977c2f93f4eb5e91f9ef0eb4f804b9f4"
        ),
        PayloadEntry(
            id: "ElNinoAutoloader",
            filename: "eymenhuda-elninoautoloader-v1.0.8.elf",
            version: "v1.0.8",
            url: "https://github.com/eymenhuda/elnino-autoloader/releases/download/elnino-v1.0.8/eymenhuda-elninoautoloader.elf",
            note: "ElNino 离线 WebKit autoloader（14.00–14.42；装到 PS5 后从主屏 App 注入，无需 DNS/HTTPS）",
            repo: "eymenhuda/elnino-autoloader",
            assetName: "eymenhuda-elninoautoloader.elf",
            sha256: "040af33f27016ddb3806b93dc70aaa7d64ff3d4b1d8e77122a06902c3e5ff157"
        )
    ]

    static func cacheDir(root: URL) -> URL {
        root.appendingPathComponent("payloads-cache")
    }

    static func localPath(root: URL, filename: String) -> URL {
        cacheDir(root: root).appendingPathComponent(filename)
    }

    /// 已更新版本记录，位于 elnino 根目录的上一级（与 payload-order.json 同目录）。
    static func metaURL(root: URL) -> URL {
        root.deletingLastPathComponent().appendingPathComponent("payload-meta.json")
    }

    /// 排序文件，位于 elnino 根目录的上一级（与 payload-meta.json 同目录）。
    /// serve 以 root 运行时默认的 Application Support 会解析到 /var/root，必须用 root 推导。
    static func orderURL(root: URL) -> URL {
        root.deletingLastPathComponent().appendingPathComponent("payload-order.json")
    }

    /// 默认排序文件（GUI 进程以当前用户运行）。
    static func defaultOrderURL() -> URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("PS5助手/payload-order.json")
    }

    /// 缓存目录内所有合法 ELF（含用户导入的自定义文件）。
    static func allFiles(root: URL) -> [URL] {
        let dir = cacheDir(root: root)
        guard let files = try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) else { return [] }
        return files.filter { $0.pathExtension.lowercased() == "elf" && isValidELF($0) }
            .sorted { $0.lastPathComponent.localizedCompare($1.lastPathComponent) == .orderedAscending }
    }

    /// 按软件排序返回 ELF 列表；无排序文件时按 defaults 顺序；未在排序清单中的文件按文件名追加在后面。
    static func orderedFiles(root: URL, orderURL: URL? = nil) -> [URL] {
        let files = allFiles(root: root)
        let orderFile = orderURL ?? PayloadCatalog.orderURL(root: root)
        let saved: [String] = (try? Data(contentsOf: orderFile))
            .flatMap { try? JSONDecoder().decode([String].self, from: $0) } ?? []
        let order = saved.isEmpty ? resolvedEntries(root: root).map(\.filename) : saved
        var byName: [String: URL] = [:]
        for f in files { byName[f.lastPathComponent] = f }
        var result: [URL] = []
        for name in order {
            if let f = byName.removeValue(forKey: name) { result.append(f) }
        }
        return result + byName.values.sorted { $0.lastPathComponent < $1.lastPathComponent }
    }

    /// 勾选状态文件，位于 elnino 根目录的上一级（与 payload-order.json 同目录）。
    /// 记录的是「未勾选」的文件名，因此新导入 / 更新出来的 payload 默认处于勾选状态。
    static func selectionURL(root: URL) -> URL {
        root.deletingLastPathComponent().appendingPathComponent("payload-selection.json")
    }

    private struct SelectionFile: Codable {
        var excluded: [String]
    }

    static func loadExcluded(root: URL, selectionURL: URL? = nil) -> Set<String> {
        let file = selectionURL ?? PayloadCatalog.selectionURL(root: root)
        guard let data = try? Data(contentsOf: file),
              let parsed = try? JSONDecoder().decode(SelectionFile.self, from: data) else { return [] }
        return Set(parsed.excluded)
    }

    static func saveExcluded(_ excluded: Set<String>, root: URL, selectionURL: URL? = nil) {
        let file = selectionURL ?? PayloadCatalog.selectionURL(root: root)
        guard let data = try? JSONEncoder().encode(SelectionFile(excluded: excluded.sorted())) else { return }
        try? data.write(to: file, options: .atomic)
    }

    /// 按软件排序返回「已勾选」的 ELF 列表（所有批量发送入口都用它）。
    static func selectedFiles(root: URL, orderURL: URL? = nil, selectionURL: URL? = nil) -> [URL] {
        let excluded = loadExcluded(root: root, selectionURL: selectionURL)
        return orderedFiles(root: root, orderURL: orderURL)
            .filter { !excluded.contains($0.lastPathComponent) }
    }

    static func list(root: URL) {
        let meta = loadMeta(root: root)
        print("Payload 缓存目录: \(cacheDir(root: root).path)")
        print("──────────────────────────────────────────────────────────────────────────────────")
        for entry in resolvedEntries(root: root) {
            let file = localPath(root: root, filename: entry.filename)
            let size = (try? FileManager.default.attributesOfItem(atPath: file.path)[.size] as? NSNumber)?.intValue
            var status = size.map { "已缓存 \(formatSize($0))" } ?? "缺失"
            if let size = size, size > 4 {
                let ok = fileSHA256(file) == entry.sha256
                status = "已缓存 \(formatSize(size)) \(ok ? "SHA256 ✓" : "SHA256 ✗")"
            }
            let updatedTag = meta[entry.filename] != nil ? " (已更新)" : ""
            print("\(pad(entry.id, 16)) \(pad(entry.version + updatedTag, 16)) \(pad(status, 30)) \(entry.note)")
            print("   \(entry.filename)  sha256 \(entry.sha256)")
        }
        print("──────────────────────────────────────────────────────────────────────────────────")
    }

    // MARK: - SHA-256

    static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func fileSHA256(_ url: URL) -> String? {
        guard let data = try? Data(contentsOf: url, options: .mappedIfSafe) else { return nil }
        return sha256Hex(data)
    }

    // MARK: - 版本记录

    static func loadMeta(root: URL) -> [String: PayloadMeta] {
        guard let data = try? Data(contentsOf: metaURL(root: root)),
              let meta = try? JSONDecoder().decode([String: PayloadMeta].self, from: data) else { return [:] }
        return meta
    }

    static func saveMeta(root: URL, meta: [String: PayloadMeta]) {
        guard let data = try? JSONEncoder().encode(meta) else { return }
        let url = metaURL(root: root)
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try? data.write(to: url, options: .atomic)
    }

    /// 默认清单叠加本地已更新记录（版本 / url / 哈希 / 资产名 / 当前文件名）。
    static func resolvedEntries(root: URL) -> [PayloadEntry] {
        let meta = loadMeta(root: root)
        return defaults.map { e in
            guard let m = meta[e.filename] else { return e }
            let currentName = (m.filename?.isEmpty == false) ? m.filename! : e.filename
            return PayloadEntry(
                id: e.id,
                filename: currentName,
                version: m.version.isEmpty ? e.version : m.version,
                url: m.url.isEmpty ? e.url : m.url,
                note: e.note,
                repo: e.repo,
                assetName: m.assetName.isEmpty ? e.assetName : m.assetName,
                sha256: m.sha256.isEmpty ? e.sha256 : m.sha256
            )
        }
    }

    // MARK: - 文件名保持最新版本号

    /// 生成带最新版本号的文件名：
    /// 1) 资产名自带版本号（如 web-file-mgr-v1.19.elf）直接用资产名；
    /// 2) 否则替换当前文件名里的版本号片段（如 ElKerninoStuff-v0.1.6-kstuff.elf → v0.2.0）；
    /// 3) 文件名里没有版本号时，在扩展名前插入 -<版本>。
    static func versionedFilename(current: String, version: String, assetName: String) -> String {
        let tag = shortVersion(version)
        let ver = normalizeVersion(tag)
        guard !ver.isEmpty else { return current }
        let asset = (assetName as NSString).lastPathComponent
        if asset.lowercased().hasSuffix(".elf"), asset.lowercased().contains(ver.lowercased()) {
            return asset
        }
        guard current.lowercased().hasSuffix(".elf") else { return current }
        let pattern = "[vV]?\\d+(?:\\.\\d+)+(?:[A-Za-z]+\\d*[A-Za-z]*)*(?:-\\d+\\.[A-Za-z]+)?"
        if let regex = try? NSRegularExpression(pattern: pattern),
           let match = regex.firstMatch(in: current, range: NSRange(current.startIndex..., in: current)),
           let range = Range(match.range, in: current) {
            let token = String(current[range])
            var newTag = tag
            let oldHasV = token.lowercased().hasPrefix("v")
            let newHasV = newTag.lowercased().hasPrefix("v")
            if oldHasV && !newHasV { newTag = "v" + newTag }
            if !oldHasV && newHasV { newTag = String(newTag.dropFirst()) }
            return current.replacingCharacters(in: range, with: newTag)
        }
        let stem = String(current.dropLast(4))
        return "\(stem)-\(tag).elf"
    }

    private static func renameInOrderAndSelection(root: URL, from old: String, to new: String) {
        let orderFile = orderURL(root: root)
        if let data = try? Data(contentsOf: orderFile),
           var names = try? JSONDecoder().decode([String].self, from: data),
           names.contains(old) {
            names = names.map { $0 == old ? new : $0 }
            if let out = try? JSONEncoder().encode(names) {
                try? out.write(to: orderFile, options: .atomic)
            }
        }
        let selFile = selectionURL(root: root)
        if let data = try? Data(contentsOf: selFile),
           let parsed = try? JSONDecoder().decode(SelectionFile.self, from: data),
           parsed.excluded.contains(old) {
            saveExcluded(Set(parsed.excluded.map { $0 == old ? new : $0 }), root: root)
        }
    }

    /// 把已更新到新版本、但仍用旧文件名的缓存文件改成带最新版本号的名字，
    /// 并同步 payload-meta.json / payload-order.json / payload-selection.json。返回变更说明。
    @discardableResult
    static func migrateVersionedNames(root: URL) -> [String] {
        var meta = loadMeta(root: root)
        guard !meta.isEmpty else { return [] }
        let fm = FileManager.default
        var messages: [String] = []
        var changed = false
        for e in defaults {
            guard let m = meta[e.filename] else { continue }
            let current = (m.filename?.isEmpty == false) ? m.filename! : e.filename
            let desired = versionedFilename(current: current, version: m.version,
                                            assetName: m.assetName.isEmpty ? e.assetName : m.assetName)
            guard desired != current, desired.lowercased().hasSuffix(".elf"), !desired.contains("/") else { continue }
            let src = localPath(root: root, filename: current)
            let dst = localPath(root: root, filename: desired)
            if !fm.fileExists(atPath: dst.path) {
                guard fm.fileExists(atPath: src.path) else { continue }
                do {
                    try fm.moveItem(at: src, to: dst)
                } catch {
                    messages.append("⚠ 重命名 \(current) 失败: \(error.localizedDescription)")
                    continue
                }
            } else if fm.fileExists(atPath: src.path) {
                try? fm.removeItem(at: src)
            }
            var nm = m
            nm.filename = desired
            meta[e.filename] = nm
            changed = true
            renameInOrderAndSelection(root: root, from: current, to: desired)
            messages.append("↺ \(e.id) 文件名已更新为最新版: \(current) → \(desired)")
        }
        if changed { saveMeta(root: root, meta: meta) }
        return messages
    }

    // MARK: - 下载、校验与更新

    @discardableResult
    static func ensure(root: URL, force: Bool = false, log: (String) -> Void = { print($0) }) -> Int {
        try? FileManager.default.createDirectory(at: cacheDir(root: root), withIntermediateDirectories: true)
        var failures = 0
        let defaultKeyById = Dictionary(uniqueKeysWithValues: defaults.map { ($0.id, $0.filename) })
        for entry in resolvedEntries(root: root) {
            let file = localPath(root: root, filename: entry.filename)
            if !force && isValidELF(file) {
                let actual = fileSHA256(file) ?? ""
                if entry.sha256.isEmpty {
                    log("缓存命中 \(entry.id) -> \(file.lastPathComponent)（无哈希记录，跳过校验）")
                    continue
                }
                if actual.lowercased() == entry.sha256.lowercased() {
                    log("缓存命中 \(entry.id) -> \(file.lastPathComponent)（SHA-256 校验通过）")
                    continue
                }
                log("⚠ \(entry.id) 缓存 SHA-256 不匹配（期望 \(entry.sha256.prefix(12))…，实际 \(actual.prefix(12))…），重新下载")
            }
            do {
                let bytes = try download(entry: entry)
                try bytes.write(to: file, options: .atomic)
                var meta = loadMeta(root: root)
                let metaKey = defaultKeyById[entry.id] ?? entry.filename
                meta[metaKey] = PayloadMeta(version: entry.version, sha256: sha256Hex(bytes), url: entry.url, assetName: entry.assetName, filename: entry.filename)
                saveMeta(root: root, meta: meta)
                log("已缓存 \(entry.id) \(entry.version) -> \(file.lastPathComponent) (\(formatSize(bytes.count))，SHA-256 校验通过)")
            } catch {
                failures += 1
                log("下载失败 \(entry.id): \(error.localizedDescription)")
            }
        }
        return failures
    }

    /// 检查各默认 payload 是否有新版本。输出 tab 分隔行，供 App 解析：
    /// UP2DATE\t<id>\t<filename>\t<当前版本>\t<最新 tag>
    /// UPDATE\t<id>\t<filename>\t<当前版本>\t<最新 tag>\t<下载 url>\t<资产名>\t<sha256>
    /// ERROR\t<id>\t<原因>
    static func checkUpdates(root: URL, log: (String) -> Void = { print($0) }) {
        for entry in resolvedEntries(root: root) {
            do {
                let release = try fetchLatestRelease(repo: entry.repo)
                if normalizeVersion(release.tag) == normalizeVersion(entry.version) {
                    log("UP2DATE\t\(entry.id)\t\(entry.filename)\t\(entry.version)\t\(release.tag)")
                    continue
                }
                guard let asset = pickAsset(release.assets, preferred: entry.assetName) else {
                    log("ERROR\t\(entry.id)\t最新版 \(release.tag) 中未找到 ELF 资产")
                    continue
                }
                let digest = asset.digest.lowercased().hasPrefix("sha256:")
                    ? String(asset.digest.dropFirst("sha256:".count)) : ""
                log("UPDATE\t\(entry.id)\t\(entry.filename)\t\(entry.version)\t\(release.tag)\t\(asset.url)\t\(asset.name)\t\(digest)")
            } catch {
                log("ERROR\t\(entry.id)\t\(error.localizedDescription)")
            }
        }
    }

    /// 下载指定 release 资产到本地缓存，校验 SHA-256 后写入并记录版本。
    static func applyUpdate(root: URL, filename: String, url: String, version: String,
                            assetName: String, sha256: String,
                            log: (String) -> Void = { print($0) }) throws {
        guard !filename.isEmpty, !url.isEmpty, !version.isEmpty else {
            throw NSError(domain: "PayloadCatalog", code: -10, userInfo: [NSLocalizedDescriptionKey: "缺少 filename / url / version 参数"])
        }
        let bytes = try downloadBytes(urlString: url)
        guard isValidELFBytes(bytes) else {
            throw NSError(domain: "PayloadCatalog", code: -4, userInfo: [NSLocalizedDescriptionKey: "下载内容不是 ELF（可能被网关拦截）"])
        }
        let actual = sha256Hex(bytes)
        if !sha256.isEmpty && actual.lowercased() != sha256.lowercased() {
            throw NSError(domain: "PayloadCatalog", code: -5, userInfo: [NSLocalizedDescriptionKey: "SHA-256 校验失败（期望 \(sha256.prefix(12))…，实际 \(actual.prefix(12))…）"])
        }
        try? FileManager.default.createDirectory(at: cacheDir(root: root), withIntermediateDirectories: true)
        let resolved = resolvedEntries(root: root)
        let metaKey = defaults.first { d in
            d.filename == filename || resolved.first(where: { $0.id == d.id })?.filename == filename
        }?.filename ?? filename
        let oldName = filename
        let shownVersion = shortVersion(version)
        let newName = versionedFilename(current: oldName, version: version, assetName: assetName)
        let file = localPath(root: root, filename: newName)
        try bytes.write(to: file, options: .atomic)
        if newName != oldName {
            try? FileManager.default.removeItem(at: localPath(root: root, filename: oldName))
            renameInOrderAndSelection(root: root, from: oldName, to: newName)
        }
        var meta = loadMeta(root: root)
        meta[metaKey] = PayloadMeta(version: shownVersion, sha256: actual, url: url, assetName: assetName, filename: newName)
        saveMeta(root: root, meta: meta)
        log("✓ 已更新 \(newName) → \(shownVersion)（\(formatSize(bytes.count))，SHA-256 \(sha256.isEmpty ? "已计算" : "校验通过")）")
        if newName != oldName {
            log("↺ 文件名已更新为最新版: \(oldName) → \(newName)")
        }
    }

    // MARK: - 发送到 PS5 elfldr

    /// 向 PS5 elfldr (<PS5 IP>:9021) 发送裸 ELF 字节流；id 可为默认 ID 或缓存文件名。
    static func send(root: URL, id: String, ps5Host: String, port: UInt16 = 9021,
                     log: (String) -> Void = { print($0) }) throws {
        let filename: String
        if let entry = resolvedEntries(root: root).first(where: { $0.id.lowercased() == id.lowercased() }) {
            filename = entry.filename
        } else if id.lowercased().hasSuffix(".elf") && !id.contains("/") {
            filename = id
        } else {
            throw NSError(domain: "PayloadCatalog", code: -1, userInfo: [NSLocalizedDescriptionKey: "未知 payload: \(id)，可选: \(defaults.map(\.id).joined(separator: ", ")) 或导入的 .elf 文件名"])
        }
        try deliver(root: root, filename: filename, ps5Host: ps5Host, log: log)
    }

    static func sendFile(root: URL, filename: String, ps5Host: String, port: UInt16 = 9021,
                         log: (String) -> Void = { print($0) }) throws {
        let file = localPath(root: root, filename: filename)
        guard isValidELF(file) else {
            throw NSError(domain: "PayloadCatalog", code: -2, userInfo: [NSLocalizedDescriptionKey: "缓存缺失或损坏: \(file.path)，先运行 fetch 或导入"])
        }
        let data = try Data(contentsOf: file)
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw NSError(domain: "socket", code: Int(errno)) }
        defer { close(fd) }

        var timeout = timeval(tv_sec: 5, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        let resolved = withUnsafeMutablePointer(to: &addr.sin_addr) { inet_pton(AF_INET, ps5Host, $0) }
        guard resolved == 1 else {
            throw NSError(domain: "PayloadCatalog", code: -3, userInfo: [NSLocalizedDescriptionKey: "无效的 PS5 IP: \(ps5Host)"])
        }
        let connected = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connected == 0 else {
            throw NSError(domain: "connect", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "\(String(cString: strerror(errno)))，确认 PS5 elfldr 已在 \(ps5Host):\(port) 运行"])
        }

        var sent = 0
        while sent < data.count {
            let chunk = data[sent..<min(sent + 65536, data.count)]
            let n = chunk.withUnsafeBytes { Darwin.send(fd, $0.baseAddress!, $0.count, 0) }
            if n <= 0 {
                throw NSError(domain: "send", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: String(cString: strerror(errno))])
            }
            sent += n
        }
        log("已发送 \(filename) (\(formatSize(data.count))) -> \(ps5Host):\(port)")
    }

    /// 可选：不经过 elfldr(9021)，而是通过 FTP(2121) 上传到 PS5 指定路径的 payload。
    /// OnionHEN 不再需要预置 kstuff 文件，ElKerninoStuff 改为直接经 9021 先发送，因此默认为空。
    static let ftpTargets: [String: String] = [:]

    /// 若该缓存文件需要 FTP 上传，返回其远端路径；否则返回 nil（走 9021 elfldr）。
    /// 兼容用户排序里写成 ID 的情况：调用方传入的是缓存文件名。
    static func ftpRemotePath(root: URL, filename: String) -> String? {
        if let entry = resolvedEntries(root: root).first(where: { $0.filename == filename }) {
            return ftpTargets[entry.id]
        }
        return nil
    }

    /// 将缓存 ELF 通过 FTP 上传到 PS5（默认 nexHEN ftpsrv 端口 2121）。
    static func ftpUpload(root: URL, filename: String, ps5Host: String, port: UInt16 = 2121,
                          remotePath: String, log: (String) -> Void = { print($0) }) throws {
        let file = localPath(root: root, filename: filename)
        guard isValidELF(file) else {
            throw NSError(domain: "PayloadCatalog", code: -2, userInfo: [NSLocalizedDescriptionKey: "缓存缺失或损坏: \(file.path)，先运行 fetch 或导入"])
        }
        let size = (try? Data(contentsOf: file).count) ?? 0
        let url = "ftp://\(ps5Host):\(port)\(remotePath)"
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        process.arguments = ["-sS", "--connect-timeout", "5", "--max-time", "90", "-T", file.path, url]
        let pipe = Pipe()
        process.standardError = pipe
        process.standardOutput = pipe
        try process.run()
        let output = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            let msg = String(data: output, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            throw NSError(domain: "FTP", code: Int(process.terminationStatus),
                          userInfo: [NSLocalizedDescriptionKey: "FTP 上传失败（确认 nexHEN 的 FTP \(ps5Host):\(port) 已启动）: \(msg.isEmpty ? "curl exit \(process.terminationStatus)" : msg)"])
        }
        log("已通过 FTP 上传 \(filename) (\(formatSize(size))) -> \(ps5Host):\(port)\(remotePath)")
    }

    /// 按 payload 类型选择投递方式：在 ftpTargets 里的走 FTP，其余发送给 elfldr(9021)。
    static func deliver(root: URL, filename: String, ps5Host: String,
                        log: (String) -> Void = { print($0) }) throws {
        if let remote = ftpRemotePath(root: root, filename: filename) {
            try ftpUpload(root: root, filename: filename, ps5Host: ps5Host, remotePath: remote, log: log)
        } else {
            try sendFile(root: root, filename: filename, ps5Host: ps5Host, log: log)
        }
    }

    // MARK: - 内部工具

    private static func download(entry: PayloadEntry) throws -> Data {
        let data = try downloadBytes(urlString: entry.url, timeout: 120)
        guard isValidELFBytes(data) else {
            throw NSError(domain: "PayloadCatalog", code: -4, userInfo: [NSLocalizedDescriptionKey: "下载内容不是 ELF（可能被网关拦截）"])
        }
        let actual = sha256Hex(data)
        if !entry.sha256.isEmpty && actual.lowercased() != entry.sha256.lowercased() {
            throw NSError(domain: "PayloadCatalog", code: -5, userInfo: [NSLocalizedDescriptionKey: "SHA-256 校验失败（期望 \(entry.sha256.prefix(12))…，实际 \(actual.prefix(12))…）"])
        }
        return data
    }

    private static func downloadBytes(urlString: String, timeout: TimeInterval = 120) throws -> Data {
        guard let url = URL(string: urlString) else {
            throw NSError(domain: "PayloadCatalog", code: -1, userInfo: [NSLocalizedDescriptionKey: "无效 URL"])
        }
        var request = URLRequest(url: url)
        request.timeoutInterval = timeout
        request.setValue("elnino-dns", forHTTPHeaderField: "User-Agent")

        let semaphore = DispatchSemaphore(value: 0)
        var result: Result<Data, Error>?
        URLSession.shared.dataTask(with: request) { data, response, error in
            if let error = error {
                result = .failure(error)
            } else if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
                result = .failure(NSError(domain: "HTTP", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: "HTTP \(http.statusCode)"]))
            } else if let data = data {
                result = .success(data)
            } else {
                result = .failure(NSError(domain: "Download", code: -1, userInfo: [NSLocalizedDescriptionKey: "空响应"]))
            }
            semaphore.signal()
        }.resume()
        semaphore.wait()
        return try result!.get()
    }

    struct ReleaseAsset {
        let name: String
        let url: String
        let digest: String
    }

    struct ReleaseInfo {
        let tag: String
        let assets: [ReleaseAsset]
    }

    private static func fetchLatestRelease(repo: String) throws -> ReleaseInfo {
        let urlString = "https://api.github.com/repos/\(repo)/releases/latest"
        var request = URLRequest(url: URL(string: urlString)!)
        request.timeoutInterval = 15
        request.setValue("elnino-dns", forHTTPHeaderField: "User-Agent")
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")

        let semaphore = DispatchSemaphore(value: 0)
        var payload: Data?
        var failure: Error?
        URLSession.shared.dataTask(with: request) { data, response, error in
            if let error = error {
                failure = error
            } else if let http = response as? HTTPURLResponse {
                if http.statusCode == 200 {
                    payload = data
                } else if http.statusCode == 403 {
                    failure = NSError(domain: "GitHub", code: 403, userInfo: [NSLocalizedDescriptionKey: "GitHub API 403（可能触发限流）"])
                } else {
                    failure = NSError(domain: "GitHub", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: "GitHub API HTTP \(http.statusCode)"])
                }
            }
            semaphore.signal()
        }.resume()
        semaphore.wait()
        if let failure = failure { throw failure }
        guard let data = payload,
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let tag = obj["tag_name"] as? String else {
            throw NSError(domain: "GitHub", code: -1, userInfo: [NSLocalizedDescriptionKey: "无法解析 GitHub release"])
        }
        var assets: [ReleaseAsset] = []
        if let arr = obj["assets"] as? [[String: Any]] {
            for a in arr {
                guard let name = a["name"] as? String,
                      let url = a["browser_download_url"] as? String else { continue }
                assets.append(ReleaseAsset(name: name, url: url, digest: (a["digest"] as? String) ?? ""))
            }
        }
        return ReleaseInfo(tag: tag, assets: assets)
    }

    private static func normalizeVersion(_ v: String) -> String {
        var s = v.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        // 处理带仓库前缀的 tag（如 elnino-v1.0.8 → v1.0.8 → 1.0.8）
        if let dash = s.lastIndex(of: "-"), dash > s.startIndex,
           s[..<dash].contains(where: { $0.isLetter }),
           s[s.index(after: dash)...].hasPrefix("v") {
            s = String(s[s.index(after: dash)...])
        }
        if s.hasPrefix("v") { s.removeFirst() }
        return s
    }

    /// 供文件名与界面展示的短版本号（elnino-v1.0.8 → v1.0.8）
    static func shortVersion(_ raw: String) -> String {
        let t = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let n = normalizeVersion(t)
        if t.lowercased().hasPrefix("v") || t.lowercased().contains("-v") { return "v" + n }
        return n
    }

    private static func pickAsset(_ assets: [ReleaseAsset], preferred: String) -> ReleaseAsset? {
        if let exact = assets.first(where: { $0.name.lowercased() == preferred.lowercased() }) { return exact }
        return assets.first(where: { $0.name.lowercased().hasSuffix(".elf") })
    }

    private static func isValidELF(_ url: URL) -> Bool {
        guard let data = try? Data(contentsOf: url, options: .mappedIfSafe), data.count > 4 else { return false }
        return data[0] == 0x7f && data[1] == 0x45 && data[2] == 0x4c && data[3] == 0x46
    }

    private static func isValidELFBytes(_ data: Data) -> Bool {
        data.count > 4 && data[0] == 0x7f && data[1] == 0x45 && data[2] == 0x4c && data[3] == 0x46
    }

    private static func formatSize(_ bytes: Int) -> String {
        bytes >= 1_000_000 ? String(format: "%.2f MB", Double(bytes) / 1_000_000)
            : bytes >= 1_000 ? String(format: "%.1f KB", Double(bytes) / 1_000)
            : "\(bytes) B"
    }

    private static func pad(_ text: String, _ width: Int) -> String {
        var w = 0
        for scalar in text.unicodeScalars {
            let v = scalar.value
            w += (v >= 0x2e80 && v <= 0x9fff) || (v >= 0xff00 && v <= 0xffef) ? 2 : 1
        }
        return text + String(repeating: " ", count: max(0, width - w))
    }
}
