import SwiftUI
import UniformTypeIdentifiers

struct DiskView: View {
    @Environment(AppModel.self) private var model
    let disk: Disk
    @State private var imaging: ImagingModel?

    var body: some View {
        Form {
            Section {
                LabeledContent("Size", value: disk.size.formatted(.byteCount(style: .file)))
                LabeledContent("Connection", value: [disk.bus, disk.isSSD ? "solid state" : ""].filter { !$0.isEmpty }.joined(separator: ", "))
                LabeledContent("Health (S.M.A.R.T.)") {
                    switch disk.smart {
                    case "Verified": Label("OK", systemImage: "checkmark.circle")
                    case "Failing": Label("Failing. Make an image first.", systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red)
                    default: Text("Not reported").foregroundStyle(.secondary)
                    }
                }
            }
            if disk.isInternal && !disk.isImage {
                Section {
                    Label {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Scanning this Mac\u{2019}s internal disk rarely works").fontWeight(.medium)
                            Text("On Macs with a T2 or Apple chip the internal disk is always encrypted and erases deleted blocks right away. No app can read deleted files back from it. Snapshots can still hold them.")
                                .foregroundStyle(.secondary)
                            Button("Look in Snapshots") { model.page = .snapshots }
                        }
                    } icon: { Image(systemName: "lock.laptopcomputer").foregroundStyle(.orange) }
                }
            }
            if !disk.parts.isEmpty {
                Section("Volumes") {
                    ForEach(disk.parts) { p in
                        LabeledContent {
                            Text(p.size.formatted(.byteCount(style: .file)))
                        } label: {
                            Text(p.name)
                            Text([p.kind, p.mount == nil ? "not mounted" : "mounted"].filter { !$0.isEmpty }.joined(separator: ", "))
                        }
                    }
                    if disk.mounted && !disk.isInternal {
                        HStack {
                            Text("Unmount it so nothing can overwrite the deleted files.").foregroundStyle(.secondary)
                            Spacer()
                            Button("Unmount") { unmount() }
                        }
                    }
                }
            }
            Section {
                action("Deep Scan", "Finds deleted files by name and by content, and looks for lost partitions. Reads all free space.", "Scan", prominent: true) { model.scan(disk: disk, quick: false) }
                action("Quick Scan", "Reads file system records only. Takes seconds.", "Scan") { model.scan(disk: disk, quick: true) }
                action("Make an Image", "Copies the whole disk to a file, working around bad sectors. Do this first if the disk is failing.", "Choose\u{2026}") { makeImage() }
            }
        }
        .formStyle(.grouped)
        .navigationTitle(disk.name)
        .navigationSubtitle(disk.id)
        .sheet(item: $imaging) { ImagingView(model: $0) }
    }

    private func action(_ title: String, _ text: String, _ button: String, prominent: Bool = false, run: @escaping () -> Void) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).fontWeight(.medium)
                Text(text).font(.callout).foregroundStyle(.secondary)
            }
            Spacer(minLength: 20)
            if prominent { Button(button, action: run).buttonStyle(.borderedProminent) } else { Button(button, action: run) }
        }
        .accessibilityElement(children: .contain)
    }
    private func unmount() {
        Task {
            let r = await Shell.run("/usr/sbin/diskutil", ["unmountDisk", disk.id])
            if r.status != 0 { model.error = "The disk is in use. Close files and apps that use it, then try again.\n\n\(r.err)" }
            await model.reload()
        }
    }
    private func makeImage() {
        let p = NSSavePanel()
        p.nameFieldStringValue = "\(disk.name.replacingOccurrences(of: "/", with: "-")).img"
        p.message = "Save to a different disk with at least \(disk.size.formatted(.byteCount(style: .file))) free. To continue an unfinished image, choose the same file."
        Task {
            guard let url = await p.pick() else { return }
            do { let m = ImagingModel(source: try await .device(disk.id, title: disk.name), out: url); imaging = m; m.start() }
            catch is CancellationError {} catch { model.error = error.localizedDescription }
        }
    }
}

@MainActor @Observable
final class ImagingModel: Identifiable {
    let source: ScanSource
    let out: URL
    private(set) var last = Event(t: "progress")
    private(set) var finished = false
    private(set) var error: String?
    @ObservationIgnored private let engine = Engine()
    init(source: ScanSource, out: URL) { (self.source, self.out) = (source, out) }
    func start() {
        Task {
            do { try await engine.run(["image", "--out", out.path] + source.args, devices: source.handles, env: source.env) { [weak self] in if let e = $0.last { self?.last = e } } }
            catch { self.error = error.localizedDescription }
            finished = true
        }
    }
    func stop() { engine.stop() }
}

struct ImagingView: View {
    @Environment(AppModel.self) private var app
    @Environment(\.dismiss) private var dismiss
    let model: ImagingModel
    var body: some View {
        let e = model.last
        VStack(alignment: .leading, spacing: 14) {
            Text(model.finished ? (model.error != nil ? "Image not finished" : e.complete == true ? "Image finished" : "Image paused") : "Making an image").font(.headline)
            if let err = model.error {
                Text(err)
            } else if model.finished {
                Text(e.complete == true
                    ? ((e.bad ?? 0) == 0 ? "Every sector was copied." : "\((e.bad ?? 0).formatted(.byteCount(style: .file))) could not be read and is blank in the image.")
                    : "To continue later, choose Make an Image again and pick the same file.")
            } else {
                ProgressView(value: Double(e.done ?? 0), total: Double(max(e.total ?? 1, 1)))
                Text("\(e.phase ?? "Starting"). \((e.done ?? 0).formatted(.byteCount(style: .file))) of \((e.total ?? 0).formatted(.byteCount(style: .file))), \((e.rate ?? 0).formatted(.byteCount(style: .file))) per second. Unreadable: \((e.bad ?? 0).formatted(.byteCount(style: .file)))")
                    .font(.callout).foregroundStyle(.secondary).monospacedDigit()
            }
            HStack {
                Spacer()
                if model.finished {
                    Button("Close") { dismiss() }.keyboardShortcut(.cancelAction)
                    if model.error == nil, e.complete == true {
                        Button("Scan the Image") { dismiss(); app.scan(image: model.out) }.keyboardShortcut(.defaultAction)
                    }
                } else { Button("Stop") { model.stop() } }
            }
        }
        .padding(20).frame(width: 460)
        .interactiveDismissDisabled(!model.finished)
    }
}

struct SnapshotsView: View {
    @Environment(AppModel.self) private var model
    @State private var snapshots: [Snapshot]?
    @State private var working = false
    var body: some View {
        Form {
            Section {
                Text("macOS keeps short-lived snapshots of this Mac\u{2019}s disk, mostly for Time Machine. xdisk lists the files a snapshot still holds that are now gone from your home folders.")
                    .foregroundStyle(.secondary)
            }
            Section("Snapshots on this Mac") {
                if let snapshots {
                    if snapshots.isEmpty { Text("There are none right now.").foregroundStyle(.secondary) }
                    ForEach(snapshots) { s in
                        HStack {
                            VStack(alignment: .leading) {
                                Text(s.date?.formatted(date: .complete, time: .shortened) ?? s.id)
                                if s.date != nil { Text(s.id).font(.caption).foregroundStyle(.secondary) }
                            }
                            Spacer()
                            Button("Find Deleted Files") { model.compare(s) }
                        }
                    }
                } else { ProgressView().controlSize(.small) }
            }
            Section {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Protect files from now on").fontWeight(.medium)
                        Text("Takes a snapshot now. macOS deletes it after about a day, or sooner if space runs low. It is not a backup.").font(.callout).foregroundStyle(.secondary)
                    }
                    Spacer(minLength: 20)
                    Button("Take Snapshot") {
                        working = true
                        Task {
                            do { try await Snapshot.create() } catch { model.error = error.localizedDescription }
                            snapshots = await Snapshot.all()
                            working = false
                        }
                    }.disabled(working)
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Snapshots")
        .task { snapshots = await Snapshot.all() }
    }
}
