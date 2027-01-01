import CSupport
import Foundation

struct FileItem: Decodable, Identifiable, Hashable {
    enum State: String, Decodable { case existing, deleted, lost, carved }
    enum Chance: String, Decodable, Comparable {
        case none, low, medium, high
        private var rank: Int { switch self { case .none: 0; case .low: 1; case .medium: 2; case .high: 3 } }
        static func < (a: Self, b: Self) -> Bool { a.rank < b.rank }
        var label: String { switch self { case .none: "None"; case .low: "Low"; case .medium: "Fair"; case .high: "High" } }
    }
    let id: Int
    let name, path: String
    let size: Int64
    let mtime: Int64
    let ext, cat: String
    let state: State
    let chance: Chance
    let why, fs: String

    var date: Date? { mtime > 0 ? Date(timeIntervalSince1970: Double(mtime)) : nil }
    var sortDate: Int64 { mtime }
    /// macOS bookkeeping that nobody wants to recover.
    var isSystem: Bool {
        name.hasPrefix("._") || name == ".DS_Store"
            || [".Spotlight-V100", ".fseventsd", "System Volume Information", ".TemporaryItems", ".DocumentRevisions-V100"].contains { path.hasPrefix($0) }
    }
    static func == (a: Self, b: Self) -> Bool { a.id == b.id }
    func hash(into h: inout Hasher) { h.combine(id) }
}

struct SessionHead: Decodable {
    let source: String
    let size: Int64
    let created: Int64
    let complete, deep: Bool
    let files: Int
    let notes: [String]
    /// For several disks: where each one was, as a path, an address or `size:BYTES`, and a sample.
    var inputs: [[String]]?
}

/// One JSON line from the engine. Every field is optional; `t` says which apply.
struct Event: Decodable {
    let t: String
    var items: [FileItem]?
    var ids: [Int]?
    var text, name, phase, folder, file, result, why, kind, label: String?
    var size, done, total, rate, bad, zero, base: Int64?
    var found, files, count, checked, verified, unchecked, damaged, failed: Int?
    var complete, stopped, lost: Bool?
    var head: SessionHead?
    var volumes: [Assembled]?
    var layouts: [Layout]?
    var notes: [String]?
    var disks: [RemoteDisk]?
}
/// An array or volume that describes itself.
struct Assembled: Decodable, Hashable { let title: String; let size: Int64 }
/// A way the disks may fit together, worked out from their contents.
struct Layout: Decodable, Hashable, Identifiable {
    let spec, title: String
    let agree, of, files, bad: Int
    let sure: Bool
    var id: String { spec }
    /// The order of the disks, which tells similar layouts apart.
    var arrangement: String {
        let p = spec.split(separator: ",")
        let order = p.count > 3 ? p[3].split(separator: "/").map { Int($0).map { "\($0 + 1)" } ?? "missing" }.joined(separator: ", ") : ""
        return (p.count > 1 && p[1] != "-" ? "\(p[1]), " : "") + "order \(order)"
    }
}
struct RemoteDisk: Decodable, Hashable, Identifiable {
    let path, name, kind, level, used_by, mount: String
    let size: Int64
    var id: String { path }
    /// Nothing is built on top of it, so files are read from here.
    var isTop: Bool { used_by.isEmpty && (kind == "volume" || kind == "array" || !mount.isEmpty) }
    var detail: String {
        let what = kind == "array" ? "array, \(level)" : kind
        return [path, what, mount.isEmpty ? "" : "in use at \(mount)"].filter { !$0.isEmpty }.joined(separator: ", ")
    }
}

struct EngineError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

/// Runs the bundled engine. A crash there can never take the app down, and the
/// engine gets nothing but a read-only descriptor.
final class Engine: @unchecked Sendable {
    private let process = Process()

    static var binary: URL {
        Bundle.main.executableURL!.deletingLastPathComponent().appendingPathComponent("xdisk-engine")
    }

    /// `onEvents` is called on the main actor with batches in order.
    func run(_ args: [String], devices: [FileHandle] = [], env: [String: String] = [:], onEvents: @escaping @MainActor ([Event]) -> Void) async throws {
        let out = Pipe()
        process.executableURL = Self.binary
        process.arguments = args
        if devices.count > 1 {
            let s = xd_hand_over(devices.map(\.fileDescriptor), Int32(devices.count))
            guard s >= 0 else { throw EngineError(message: String(cString: strerror(-s))) }
            process.standardInput = FileHandle(fileDescriptor: s, closeOnDealloc: true)
        } else {
            process.standardInput = devices.first ?? FileHandle.nullDevice
        }
        if !env.isEmpty { process.environment = ProcessInfo.processInfo.environment.merging(env) { $1 } }
        process.standardOutput = out
        process.standardError = FileHandle.nullDevice
        try process.run()
        let handle = out.fileHandleForReading
        let failure: String? = await Task.detached(priority: .userInitiated) {
            var pending = Data()
            var failure: String?
            let decoder = JSONDecoder()
            while case let chunk = handle.availableData, !chunk.isEmpty {
                pending.append(chunk)
                guard let end = pending.lastIndex(of: 10) else { continue }
                let events = pending[...end].split(separator: 10).compactMap { try? decoder.decode(Event.self, from: $0) }
                pending = Data(pending[(end + 1)...])
                if let e = events.last(where: { $0.t == "error" }) { failure = e.text }
                await onEvents(events)
            }
            return failure
        }.value
        process.waitUntilExit()
        if let failure { throw EngineError(message: failure) }
        if process.terminationReason == .uncaughtSignal || process.terminationStatus != 0 {
            throw EngineError(message: "The recovery engine stopped unexpectedly (\(process.terminationStatus)).")
        }
    }

    /// Ask for a clean stop; partial results are kept.
    func stop() {
        guard process.isRunning else { return }
        process.resume()
        process.terminate()
    }
    func pause() { if process.isRunning { process.suspend() } }
    func resume() { if process.isRunning { process.resume() } }
}

enum Shell {
    struct Result: Sendable { let status: Int32; let out: Data; let err: String }
    static func run(_ tool: String, _ args: [String]) async -> Result {
        await Task.detached {
            let p = Process(), o = Pipe(), e = Pipe()
            p.executableURL = URL(fileURLWithPath: tool)
            p.arguments = args
            p.standardInput = FileHandle.nullDevice
            p.standardOutput = o
            p.standardError = e
            guard (try? p.run()) != nil else { return Result(status: -1, out: Data(), err: "\(tool) is missing") }
            // Drain stderr separately so neither pipe can fill up and block the tool.
            let errTask = Task.detached { e.fileHandleForReading.readDataToEndOfFile() }
            let out = o.fileHandleForReading.readDataToEndOfFile()
            let err = await errTask.value
            p.waitUntilExit()
            return Result(status: p.terminationStatus, out: out, err: String(decoding: err, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
        }.value
    }
    static func plist(_ tool: String, _ args: [String]) async -> [String: Any] {
        let r = await run(tool, args)
        return (try? PropertyListSerialization.propertyList(from: r.out, format: nil)) as? [String: Any] ?? [:]
    }
}
