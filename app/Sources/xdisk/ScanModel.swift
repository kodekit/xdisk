import Observation
import SwiftUI

enum Category: String, CaseIterable, Identifiable {
    case photo, video, audio, document, archive, other
    var id: Self { self }
    var title: String {
        switch self { case .photo: "Photos"; case .video: "Videos"; case .audio: "Audio"; case .document: "Documents"; case .archive: "Archives"; case .other: "Other" }
    }
    var symbol: String {
        switch self { case .photo: "photo"; case .video: "film"; case .audio: "waveform"; case .document: "doc.text"; case .archive: "archivebox"; case .other: "doc" }
    }
}

struct RecoverySummary: Identifiable {
    let id = UUID()
    let folder: URL
    let verified, unchecked, damaged, failed: Int
    let stopped: Bool
}

@MainActor @Observable
final class ScanModel: Identifiable {
    enum Phase: Equatable { case scanning, paused, finished, failed(String) }

    let title: String
    let detail: String
    let isSnapshot: Bool
    private(set) var phase = Phase.scanning
    private(set) var step = "Starting"
    private(set) var done: Int64 = 0
    private(set) var total: Int64 = 0
    private(set) var rate: Int64 = 0
    private(set) var bad: Int64 = 0
    private(set) var checked = 0
    private(set) var complete = false
    private(set) var notes: [String] = []
    private(set) var volumes: [String] = []
    private(set) var counts: [Category: Int] = [:]
    private(set) var existing = 0

    @ObservationIgnored private var files: [FileItem] = []
    private(set) var shown: [FileItem] = []
    var picked: Set<Int> = []
    var category: Category? { didSet { refresh() } }
    var search = "" { didSet { refresh() } }
    var showExisting = false { didSet { refresh() } }
    var showHopeless = false { didSet { refresh() } }
    var order = [KeyPathComparator(\FileItem.chance, order: .reverse), KeyPathComparator(\FileItem.name)] { didSet { refresh() } }

    private(set) var recovering: Event?
    var summary: RecoverySummary?
    /// Runs when the scan ends, even if this model is gone by then.
    @ObservationIgnored var onEnd: @MainActor () -> Void = {}
    var error: String?

    @ObservationIgnored private var source: ScanSource?
    @ObservationIgnored private var head: SessionHead?
    @ObservationIgnored private var engine: Engine?
    @ObservationIgnored private var recovery: Engine?
    @ObservationIgnored private var refreshTask: Task<Void, Never>?
    @ObservationIgnored private var lastRefresh = Date.distantPast
    @ObservationIgnored let session: URL
    @ObservationIgnored private let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("xdisk-\(UUID().uuidString)")

    init(source: ScanSource, snapshot: Bool = false) {
        (self.source, title, detail, isSnapshot) = (source, source.title, source.detail, snapshot)
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd HH.mm.ss"
        session = (snapshot ? FileManager.default.temporaryDirectory : Sessions.folder).appendingPathComponent("\(f.string(from: .now)).xdisksession")
    }
    init(saved: SavedSession) {
        (title, detail, isSnapshot, session, head) = (saved.title, "Scanned \(saved.date.formatted(date: .abbreviated, time: .shortened))", false, saved.url, saved.head)
    }
    deinit {
        engine?.stop()
        recovery?.stop()
        try? FileManager.default.removeItem(at: scratch)
    }

    var busy: Bool { phase == .scanning || phase == .paused }
    var fraction: Double? { total > 0 ? min(1, Double(done) / Double(total)) : nil }
    var remaining: String? {
        guard phase == .scanning, rate > 0, total > done, done > 0 else { return nil }
        return Duration.seconds(Double(total - done) / Double(rate)).formatted(.units(allowed: [.hours, .minutes, .seconds], width: .abbreviated, maximumUnitCount: 2))
    }
    var pickedSize: Int64 { files.reduce(0) { picked.contains($1.id) ? $0 + $1.size : $0 } }
    var foundCount: Int { counts.values.reduce(0, +) }
    /// Total before the chance filter, to explain an empty list.
    private(set) var hopeless = 0

    // MARK: Scanning

    func scan(quick: Bool) {
        guard let source else { return }
        try? FileManager.default.createDirectory(at: session.deletingLastPathComponent(), withIntermediateDirectories: true)
        start(["scan", "--session", session.path] + source.args + (quick ? ["--quick"] : []))
    }
    func compareSnapshot() {
        guard let source else { return }
        start(["snapdiff", "--snapshot", source.args[1], "--live", Snapshot.volume, "--session", session.path])
    }
    func searchShare() {
        guard let source else { return }
        start(["share", "--session", session.path] + source.args)
    }
    func loadSaved() {
        start(["list", "--session", session.path])
    }
    private func start(_ args: [String]) {
        let engine = Engine()
        self.engine = engine
        let (handles, env, onEnd) = (source?.handles ?? [], source?.env ?? [:], onEnd)
        Task { [weak self] in
            defer { onEnd() }
            do {
                try await engine.run(args, devices: handles, env: env) { self?.take($0) }
                self?.end(.finished)
            } catch { self?.end(.failed(error.localizedDescription)) }
        }
    }
    private func end(_ p: Phase) {
        engine = nil
        phase = p
        refresh()
    }
    func stop() { engine?.stop(); step = "Stopping" }
    func togglePause() {
        if phase == .scanning { engine?.pause(); phase = .paused } else if phase == .paused { engine?.resume(); phase = .scanning }
    }

    private func take(_ events: [Event]) {
        for e in events {
            switch e.t {
            case "files": files += e.items ?? []
            case "drop":
                let gone = Set(e.ids ?? [])
                files.removeAll { gone.contains($0.id) }
                picked.subtract(gone)
            case "phase": step = e.name ?? ""; if step != "Deep scan" { total = 0 }
            case "volume": volumes.append((e.label?.isEmpty == false ? "\(e.label!) \u{2013} " : "") + (e.kind ?? "") + (e.lost == true ? " (lost partition)" : ""))
            case "note": if let t = e.text { notes.append(t) }
            case "progress":
                (done, total, rate, bad) = (e.done ?? 0, e.total ?? 0, e.rate ?? 0, e.bad ?? 0)
                checked = e.checked ?? checked
            case "session": head = e.head; complete = e.head?.complete ?? false; notes = e.head?.notes ?? []
            case "done": complete = e.complete ?? complete
            default: break
            }
        }
        if -lastRefresh.timeIntervalSinceNow > 1 { refresh() }
    }

    /// Filter and sort off the main thread; only the newest request wins.
    private func refresh() {
        lastRefresh = .now
        refreshTask?.cancel()
        let (files, category, search, showExisting, showHopeless, order) = (files, category, search, showExisting, showHopeless, order)
        refreshTask = Task { [weak self] in
            let r = await Task.detached(priority: .userInitiated) {
                var counts: [Category: Int] = [:], existing = 0, hopeless = 0
                let list = files.filter { f in
                    if f.isSystem { return false }
                    if f.state == .existing { existing += 1; if !showExisting { return false } }
                    if f.chance == .none { hopeless += 1; if !showHopeless { return false } }
                    let c = Category(rawValue: f.cat) ?? .other
                    counts[c, default: 0] += 1
                    return (category == nil || category == c)
                        && (search.isEmpty || f.name.localizedCaseInsensitiveContains(search) || f.path.localizedCaseInsensitiveContains(search))
                }
                return (list.sorted(using: order), counts, existing, hopeless)
            }.value
            guard !Task.isCancelled, let self else { return }
            (shown, counts, existing, hopeless) = r
        }
    }

    // MARK: Recovery

    /// Saved sessions open their disk only when its contents are needed.
    private func openSource() async throws -> ScanSource {
        if let source { return source }
        guard let head else { throw EngineError(message: "This session cannot be read.") }
        let s: ScanSource
        if let inputs = head.inputs, !inputs.isEmpty {
            s = try await .again(inputs.compactMap(\.first), title: title)
        } else if head.source.hasPrefix("ssh://") {
            s = try await .again([head.source], title: title)
        } else if head.source.hasPrefix("/") && !head.source.hasPrefix("/dev/") {
            let url = URL(fileURLWithPath: head.source)
            guard FileManager.default.fileExists(atPath: url.path) else { throw EngineError(message: "The disk image \u{201C}\(url.path)\u{201D} is not there any more.") }
            s = try await .image(url)
        } else {
            guard let d = await Disk.all().first(where: { $0.size == head.size }) else {
                throw EngineError(message: "Connect the disk that was scanned (\(head.size.formatted(.byteCount(style: .file)))) and try again.")
            }
            s = try await .device(d.id, title: d.name)
        }
        source = s
        return s
    }

    func preview(_ f: FileItem) async throws -> URL {
        let dir = scratch.appendingPathComponent(String(f.id))
        if let old = try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil).first { return old }
        let src = try await openSource()
        var out: URL?, why: String?
        try await Engine().run(["recover", "--flat", "--ids", String(f.id), "--session", session.path, "--dest", dir.path] + src.args, devices: src.handles, env: src.env) { events in
            for e in events where e.t == "result" { if e.result == "failed" { why = e.why } else { out = e.file.map { URL(fileURLWithPath: $0) } } }
        }
        guard let out else { throw EngineError(message: why ?? "This file could not be read.") }
        return out
    }

    func recover(to folder: URL) {
        let ids = picked.sorted().map(String.init).joined(separator: "\n")
        recovering = Event(t: "progress")
        Task {
            defer { recovering = nil; recovery = nil }
            do {
                let src = try await openSource()
                try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
                let list = scratch.appendingPathComponent("ids.txt")
                try ids.write(to: list, atomically: true, encoding: .utf8)
                let e = Engine()
                recovery = e
                try await e.run(["recover", "--session", session.path, "--ids-file", list.path, "--dest", folder.path] + src.args, devices: src.handles, env: src.env) { [weak self] events in
                    for e in events {
                        if e.t == "progress" { self?.recovering = e }
                        if e.t == "done" {
                            self?.summary = RecoverySummary(folder: URL(fileURLWithPath: e.folder ?? folder.path), verified: e.verified ?? 0, unchecked: e.unchecked ?? 0,
                                                            damaged: e.damaged ?? 0, failed: e.failed ?? 0, stopped: e.stopped ?? false)
                        }
                    }
                }
            } catch is CancellationError {} catch { self.error = error.localizedDescription }
        }
    }
    func stopRecovery() { recovery?.stop() }
}

struct SavedSession: Identifiable, Hashable {
    let url: URL
    let head: SessionHead
    var id: URL { url }
    var date: Date { Date(timeIntervalSince1970: Double(head.created)) }
    var title: String { head.source.hasPrefix("ssh://") ? (URL(string: head.source)?.host() ?? "NAS") : head.inputs?.isEmpty == false ? head.source : head.source.hasPrefix("/") ? (head.source as NSString).lastPathComponent : "Disk, \(head.size.formatted(.byteCount(style: .file)))" }
    static func == (a: Self, b: Self) -> Bool { a.url == b.url }
    func hash(into h: inout Hasher) { h.combine(url) }
}

enum Sessions {
    static let folder = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("xdisk/Sessions")
    static func all() -> [SavedSession] {
        let urls = (try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)) ?? []
        return urls.filter { $0.pathExtension == "xdisksession" }.compactMap { u in
            guard let h = try? FileHandle(forReadingFrom: u), let d = try? h.read(upToCount: 65536), let end = d.firstIndex(of: 10),
                  let head = try? JSONDecoder().decode(SessionHead.self, from: d[..<end]) else { return nil }
            return SavedSession(url: u, head: head)
        }.sorted { $0.date > $1.date }
    }
}
