import CSupport
import Foundation

struct Part: Identifiable, Hashable {
    let id, name, kind: String
    let size: Int64
    let mount: String?
}

struct Disk: Identifiable, Hashable {
    let id, name, bus: String
    let size: Int64
    let isInternal, isSSD, isImage: Bool
    let smart: String
    let parts: [Part]
    var mounted: Bool { parts.contains { $0.mount != nil } }
    var symbol: String { isImage ? "doc.badge.gearshape" : isInternal ? "internaldrive" : bus == "Secure Digital" ? "sdcard" : "externaldrive" }

    /// Physical disks only; synthesized APFS containers are folded into their store.
    static func all() async -> [Disk] {
        let list = await Shell.plist("/usr/sbin/diskutil", ["list", "-plist"])
        let entries = list["AllDisksAndPartitions"] as? [[String: Any]] ?? []
        var volumes: [String: [Part]] = [:]
        for e in entries {
            guard let stores = e["APFSPhysicalStores"] as? [[String: Any]], let store = stores.first?["DeviceIdentifier"] as? String else { continue }
            volumes[store] = (e["APFSVolumes"] as? [[String: Any]] ?? []).compactMap { v in
                // Snapshots of the system volume are mounted in its place.
                let mount = v["MountPoint"] as? String ?? (v["MountedSnapshots"] as? [[String: Any]])?.first?["SnapshotMountPoint"] as? String
                return part(v, kind: "APFS", mount: mount)
            }
        }
        // One diskutil call per disk takes a while each, so ask for all of them at once.
        let physical = entries.filter { $0["APFSPhysicalStores"] == nil }.compactMap { $0["DeviceIdentifier"] as? String }
        let infos = await withTaskGroup(of: (String, Shell.Result).self) { g in
            for id in physical { g.addTask { (id, await Shell.run("/usr/sbin/diskutil", ["info", "-plist", id])) } }
            return await g.reduce(into: [String: Shell.Result]()) { $0[$1.0] = $1.1 }
        }
        var disks: [Disk] = []
        for id in physical {
            guard let e = entries.first(where: { $0["DeviceIdentifier"] as? String == id }) else { continue }
            let i = infos[id].flatMap { try? PropertyListSerialization.propertyList(from: $0.out, format: nil) } as? [String: Any] ?? [:]
            var parts: [Part] = []
            for p in e["Partitions"] as? [[String: Any]] ?? [] {
                guard let pid = p["DeviceIdentifier"] as? String else { continue }
                if let v = volumes[pid] { parts += v } else if p["Content"] as? String != "EFI" {
                    parts.append(part(p, kind: p["Content"] as? String ?? "", mount: p["MountPoint"] as? String))
                }
            }
            if parts.isEmpty, let m = e["MountPoint"] as? String { parts = [part(e, kind: "", mount: m)] }
            // Xcode keeps its simulator systems in attached images; they only add noise.
            if parts.contains(where: { $0.mount?.hasPrefix("/Library/Developer/CoreSimulator") == true }) { continue }
            let image = i["BusProtocol"] as? String == "Disk Image"
            let media = (i["MediaName"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "Disk"
            disks.append(Disk(
                id: id,
                name: image ? parts.first?.name ?? media : media,
                bus: i["BusProtocol"] as? String ?? "",
                size: (e["Size"] as? NSNumber)?.int64Value ?? 0,
                isInternal: i["Internal"] as? Bool ?? false,
                isSSD: i["SolidState"] as? Bool ?? false,
                isImage: image,
                smart: i["SMARTStatus"] as? String ?? "Not Supported",
                parts: parts))
        }
        return disks.sorted { ($0.isInternal ? 1 : 0, $0.id) < ($1.isInternal ? 1 : 0, $1.id) }
    }
    private static func part(_ p: [String: Any], kind: String, mount: String?) -> Part {
        let names = ["Apple_HFS": "Mac OS Extended", "Microsoft Basic Data": "exFAT / FAT / NTFS", "Windows_NTFS": "exFAT / NTFS", "DOS_FAT_32": "FAT32", "Apple_APFS": "APFS"]
        return Part(id: p["DeviceIdentifier"] as? String ?? UUID().uuidString, name: p["VolumeName"] as? String ?? "Untitled",
                    kind: names[kind] ?? kind, size: (p["Size"] as? NSNumber)?.int64Value ?? 0, mount: mount)
    }
}

/// Something that can be scanned, and how the engine should open it.
final class ScanSource {
    let title: String
    let detail: String
    /// Engine arguments naming the source.
    let args: [String]
    let handles: [FileHandle]
    let env: [String: String]
    private let cleanup: (() -> Void)?

    init(title: String, detail: String, args: [String], handles: [FileHandle] = [], env: [String: String] = [:], cleanup: (() -> Void)? = nil) {
        (self.title, self.detail, self.args, self.handles, self.env, self.cleanup) = (title, detail, args, handles, env, cleanup)
    }
    deinit { cleanup?() }

    static func device(_ id: String, title: String, name: String? = nil, cleanup: (() -> Void)? = nil) async throws -> ScanSource {
        let fd = await Task.detached { xd_open_readonly("/dev/r\(id)") }.value
        guard fd >= 0 else {
            switch -fd {
            case ECANCELED: throw CancellationError()
            case EPERM, EACCES: throw EngineError(message: "macOS did not allow reading this disk. Turn on Full Disk Access for xdisk in System Settings \u{203A} Privacy & Security, then reopen xdisk.")
            case EBUSY: throw EngineError(message: "The disk is busy. Unmount it and try again.")
            default: throw EngineError(message: String(cString: strerror(-fd)))
            }
        }
        return ScanSource(title: title, detail: id, args: ["--source", "fd:0", "--device", id] + (name.map { ["--name", $0] } ?? []), handles: [FileHandle(fileDescriptor: fd, closeOnDealloc: true)], cleanup: cleanup)
    }

    /// Several sources as one. `raid` is a layout, or empty to work it out.
    static func several(_ parts: [ScanSource], title: String, raid: String = "") -> ScanSource {
        if parts.count == 1 { return parts[0] }
        let handles = parts.flatMap(\.handles)
        var args: [String] = [], devices: [String] = [], next = 0
        for p in parts {
            guard let i = p.args.firstIndex(of: "--source") else { continue }
            if p.handles.isEmpty {
                args += ["--source", p.args[i + 1]]
            } else {
                // A single descriptor arrives as standard input itself, several through a socket.
                args += ["--source", handles.count == 1 ? "fd:0" : "in:\(next)"]
                next += 1
            }
            if let d = p.args.firstIndex(of: "--device") { devices.append(p.args[d + 1]) } else { devices.append(p.args[i + 1]) }
        }
        args += ["--device", devices.joined(separator: ","), "--name", title]
        if !raid.isEmpty { args += ["--raid", raid] }
        // The parts are kept until the end, so attached images stay attached.
        return ScanSource(title: title, detail: "\(parts.count) disks", args: args, handles: handles, env: parts.reduce(into: [:]) { $0.merge($1.env) { $1 } }) { _ = parts }
    }

    /// A disk of another computer. The password is only ever kept in memory.
    static func remote(_ login: Login, path: String) -> ScanSource {
        ScanSource(title: "\(login.host): \((path as NSString).lastPathComponent)", detail: path, args: ["--source", login.address + path], env: login.env)
    }

    /// The sources of a saved scan, by what the session noted about them.
    static func again(_ inputs: [String], title: String) async throws -> ScanSource {
        var free = await Disk.all(), parts: [ScanSource] = []
        for i in inputs {
            if i.hasPrefix("ssh://") {
                guard let l = await Login.known(for: i) else { throw EngineError(message: "Sign in to \(URL(string: i)?.host() ?? "the NAS") on the Network page first, then try again.") }
                parts.append(ScanSource(title: title, detail: i, args: ["--source", i], env: l.env))
            } else if i.hasPrefix("size:"), let n = Int64(i.dropFirst(5)) {
                guard let k = free.firstIndex(where: { $0.size == n }) else { throw EngineError(message: "Connect all disks that were scanned (one of \(n.formatted(.byteCount(style: .file))) is missing) and try again.") }
                parts.append(try await device(free.remove(at: k).id, title: title))
            } else {
                guard FileManager.default.fileExists(atPath: i) else { throw EngineError(message: "The disk image \u{201C}\(i)\u{201D} is not there any more.") }
                parts.append(ScanSource(title: title, detail: i, args: ["--source", i]))
            }
        }
        return several(parts, title: title)
    }

    /// Raw images are read directly; packed ones are attached read-only, unmounted.
    static func image(_ url: URL) async throws -> ScanSource {
        let ext = url.pathExtension.lowercased()
        if ["dmg", "sparseimage", "sparsebundle", "cdr"].contains(ext) {
            let info = await Shell.plist("/usr/bin/hdiutil", ["imageinfo", "-plist", url.path])
            if info["Format"] as? String != "UDRW" {
                let a = await Shell.plist("/usr/bin/hdiutil", ["attach", "-plist", "-nomount", "-readonly", "-noverify", url.path])
                let ids = (a["system-entities"] as? [[String: Any]] ?? []).compactMap { $0["dev-entry"] as? String }
                guard let dev = ids.min(by: { ($0.count, $0) < ($1.count, $1) }) else {
                    throw EngineError(message: "macOS could not open \u{201C}\(url.lastPathComponent)\u{201D}.")
                }
                return try await device(String(dev.dropFirst(5)), title: url.lastPathComponent, name: url.path) {
                    Task.detached { _ = await Shell.run("/usr/bin/hdiutil", ["detach", dev]) }
                }
            }
        }
        return ScanSource(title: url.lastPathComponent, detail: "Disk image", args: ["--source", url.path])
    }
}

struct Snapshot: Identifiable, Hashable {
    let id: String
    var date: Date? {
        let parts = id.split(separator: ".")
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd-HHmmss"
        return parts.lazy.compactMap { f.date(from: String($0)) }.first
    }
    static let volume = "/System/Volumes/Data"

    static func all() async -> [Snapshot] {
        let p = await Shell.plist("/usr/sbin/diskutil", ["apfs", "listSnapshots", "-plist", volume])
        return (p["Snapshots"] as? [[String: Any]] ?? []).compactMap { $0["SnapshotName"] as? String }.map(Snapshot.init).reversed()
    }
    static func create() async throws {
        let r = await Shell.run("/usr/bin/tmutil", ["localsnapshot"])
        if r.status != 0 { throw EngineError(message: r.err.isEmpty ? "macOS could not create a snapshot." : r.err) }
    }
    /// Mounted read-only for as long as the returned source lives.
    func mount() async throws -> ScanSource {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("snapshot-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let args = ["-o", "ro,nobrowse", "-s", id, Self.volume, dir.path]
        var r = await Shell.run("/sbin/mount_apfs", args)
        if r.status != 0 {
            // Some systems reserve this for administrators: macOS asks for the password.
            let cmd = (["/sbin/mount_apfs"] + args).map { "'" + $0.replacingOccurrences(of: "'", with: "'\\''") + "'" }.joined(separator: " ")
            let quoted = cmd.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
            r = await Shell.run("/usr/bin/osascript", ["-e", "do shell script \"\(quoted)\" with prompt \"xdisk wants to open a snapshot for reading.\" with administrator privileges"])
            if r.err.contains("-128") { rmdir(dir.path); throw CancellationError() }
        }
        guard r.status == 0 else {
            rmdir(dir.path)
            throw EngineError(message: "macOS did not allow opening this snapshot. Turn on Full Disk Access for xdisk in System Settings \u{203A} Privacy & Security, then reopen xdisk.\n\n\(r.err)")
        }
        return ScanSource(title: "Snapshot", detail: date?.formatted(date: .abbreviated, time: .shortened) ?? id, args: ["--source", dir.path]) {
            Task.detached {
                // rmdir only succeeds on an empty, unmounted folder.
                if await Shell.run("/sbin/umount", [dir.path]).status != 0 { _ = await Shell.run("/usr/sbin/diskutil", ["unmount", dir.path]) }
                rmdir(dir.path)
            }
        }
    }
}
