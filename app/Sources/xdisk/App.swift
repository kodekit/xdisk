import SwiftUI
import UniformTypeIdentifiers

enum Page: Hashable {
    case disk(Disk), raid, network, snapshots, session(SavedSession)
}

@MainActor @Observable
final class AppModel {
    var disks: [Disk] = []
    var sessions: [SavedSession] = []
    var page: Page? { didSet { if page != oldValue { leaveScan() } } }
    var scan: ScanModel?
    var error: String?
    var loaded = false
    let raid = RaidModel()
    let network = NetworkModel()

    func reload() async {
        disks = await Disk.all()
        sessions = Sessions.all()
        loaded = true
        if case .disk(let d)? = page, scan == nil { page = disks.first { $0.id == d.id }.map(Page.disk) }
    }
    private func leaveScan() {
        if let scan, scan.busy { scan.stop() }
        scan = nil
        if case .session(let s)? = page {
            let m = ScanModel(saved: s)
            scan = m
            m.loadSaved()
        }
    }
    func scan(disk: Disk, quick: Bool) {
        attempt { let m = ScanModel(source: try await .device(disk.id, title: disk.name)); m.onEnd = { self.sessions = Sessions.all() }; m.scan(quick: quick); return m }
    }
    func scan(image url: URL, quick: Bool = false) {
        page = nil
        attempt { let m = ScanModel(source: try await .image(url)); m.onEnd = { self.sessions = Sessions.all() }; m.scan(quick: quick); return m }
    }
    func scan(_ source: @escaping () async throws -> ScanSource, quick: Bool) {
        attempt { let m = ScanModel(source: try await source()); m.onEnd = { self.sessions = Sessions.all() }; m.scan(quick: quick); return m }
    }
    func search(share url: URL) {
        attempt { let m = ScanModel(source: ScanSource(title: url.lastPathComponent, detail: url.path, args: ["--source", url.path]), snapshot: true); m.searchShare(); return m }
    }
    func compare(_ s: Snapshot) {
        attempt { let m = ScanModel(source: try await s.mount(), snapshot: true); m.compareSnapshot(); return m }
    }
    private func attempt(_ f: @escaping () async throws -> ScanModel) {
        Task {
            do { scan = try await f() } catch is CancellationError {} catch { self.error = error.localizedDescription }
        }
    }
    func closeScan() {
        scan = nil
        if case .session? = page { page = nil }
        sessions = Sessions.all()
    }
    func openImagePanel() {
        let p = NSOpenPanel()
        p.message = "Choose a disk image: raw, .dmg, .vmdk, .vhd, .vhdx, .vdi, .qcow2, .E01\u{2026}"
        p.prompt = "Scan"
        p.treatsFilePackagesAsDirectories = false
        Task { if let u = await p.pick() { scan(image: u) } }
    }
}

extension NSSavePanel {
    /// Shows the panel as a sheet, so the app keeps running while it is open.
    func pick() async -> URL? {
        guard let w = NSApp.mainWindow ?? NSApp.windows.first(where: \.isVisible) else { return await begin() == .OK ? url : nil }
        guard w.attachedSheet == nil else { return nil }
        return await beginSheetModal(for: w) == .OK ? url : nil
    }
}

@main
struct XdiskApp: App {
    @State private var model = AppModel()
    init() {
        // File names after --raid are ours. AppKit would take them for documents to open, and show no window.
        UserDefaults.standard.register(defaults: ["NSTreatUnknownArgumentsAsOpen": "NO"])
        // Running outside a signed-in bundle (or from Terminal) still shows a normal app.
        NSApplication.shared.setActivationPolicy(.regular)
    }
    var body: some Scene {
        Window("xdisk", id: "main") {
            MainView()
                .environment(model)
                .frame(minWidth: 980, minHeight: 560)
                // A paused engine would otherwise outlive the app; a stopped one saves its results.
                .onReceive(NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification)) { _ in
                    model.scan?.stop()
                    model.scan?.stopRecovery()
                }
                .task {
                    // `xdisk --scan image.dmg` starts a scan straight away.
                    let a = CommandLine.arguments
                    if let i = a.firstIndex(of: "--scan"), i + 1 < a.count { model.scan(image: URL(fileURLWithPath: a[i + 1])) }
                    if let i = a.firstIndex(of: "--raid") {
                        model.raid.images = a[(i + 1)...].filter { !$0.hasPrefix("-") }.map { URL(fileURLWithPath: $0) }
                        model.page = .raid
                    }
                    await model.reload()
                }
        }
        .defaultSize(width: 1180, height: 740)
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("Open Disk Image\u{2026}") { model.openImagePanel() }.keyboardShortcut("o")
                Button("Refresh Disks") { Task { await model.reload() } }.keyboardShortcut("r")
            }
        }
    }
}

/// `xdisk --raid a.img b.img` opens the RAID page with these images.
struct MainView: View {
    @Environment(AppModel.self) private var model
    @State private var leaving: Page??

    /// Changing page during a scan would end it, so ask first.
    private var selection: Binding<Page?> {
        Binding { model.page } set: { new in
            if model.scan?.busy == true, model.scan?.isSnapshot == false, new != model.page { leaving = .some(new) } else { model.page = new }
        }
    }

    var body: some View {
        @Bindable var model = model
        NavigationSplitView {
            List(selection: selection) {
                Section("Disks") {
                    if model.loaded { rows(model.disks.filter { !$0.isImage }) } else { Text("Looking for disks\u{2026}").foregroundStyle(.secondary) }
                }
                if model.disks.contains(where: \.isImage) {
                    Section("Attached Images") { rows(model.disks.filter(\.isImage)) }
                }
                Section("More Sources") {
                    Label("RAID & Multiple Disks", systemImage: "square.stack.3d.up").tag(Page.raid)
                    Label("Network & NAS", systemImage: "network").tag(Page.network)
                }
                Section("This Mac") {
                    Label("Snapshots", systemImage: "clock.arrow.circlepath").tag(Page.snapshots)
                }
                if !model.sessions.isEmpty {
                    Section("Saved Scans") {
                        ForEach(model.sessions) { s in
                            Label {
                                VStack(alignment: .leading) {
                                    Text(s.title).lineLimit(1)
                                    Text("\(s.date.formatted(date: .abbreviated, time: .shortened)), \(s.head.files) files").font(.caption).foregroundStyle(.secondary)
                                }
                            } icon: { Image(systemName: "doc.text.magnifyingglass") }
                            .tag(Page.session(s))
                            .contextMenu {
                                Button("Move to Trash") {
                                    if model.page == .session(s) { model.page = nil }
                                    try? FileManager.default.trashItem(at: s.url, resultingItemURL: nil)
                                    model.sessions = Sessions.all()
                                }
                            }
                        }
                    }
                }
            }
            .navigationSplitViewColumnWidth(min: 200, ideal: 240)
            .toolbar {
                Button("Open Disk Image", systemImage: "plus") { model.openImagePanel() }.help("Scan a disk image")
                Button("Refresh", systemImage: "arrow.clockwise") { Task { await model.reload() } }.help("Look for disks again")
            }
        } detail: {
            if let scan = model.scan {
                ResultsView(scan: scan)
            } else {
                switch model.page {
                case .disk(let d)?: DiskView(disk: d)
                case .raid?: RaidView(raid: model.raid)
                case .network?: NetworkView(network: model.network)
                case .snapshots?: SnapshotsView()
                default: Welcome()
                }
            }
        }
        .dropDestination(for: URL.self) { urls, _ in
            guard let u = urls.first, model.scan?.busy != true else { return false }
            model.scan(image: u)
            return true
        }
        .alert("xdisk", isPresented: .constant(model.error != nil)) {
            Button("OK") { model.error = nil }
        } message: { Text(model.error ?? "") }
        .confirmationDialog("Stop this scan?", isPresented: .constant(leaving != nil)) {
            Button("Stop Scan") { let p = leaving; leaving = nil; if let p { model.page = p } }
            Button("Keep Scanning", role: .cancel) { leaving = nil }
        } message: { Text("What has been found so far stays under Saved Scans.") }
    }
}

private func rows(_ disks: [Disk]) -> some View {
    ForEach(disks) { d in
        Label {
            VStack(alignment: .leading) {
                Text(d.name).lineLimit(1)
                Text(d.size.formatted(.byteCount(style: .file))).font(.caption).foregroundStyle(.secondary)
            }
        } icon: { Image(systemName: d.symbol) }
        .tag(Page.disk(d))
    }
}

struct Welcome: View {
    @Environment(AppModel.self) private var model
    var body: some View {
        ContentUnavailableView {
            Label("Choose where the files were", systemImage: "externaldrive.badge.questionmark")
        } description: {
            Text("Pick a disk on the left, or drop a disk image here.\nFor files deleted from this Mac\u{2019}s own disk, start with Snapshots.\nFor a NAS, see Network & NAS.\n\nUntil the files are back, avoid using the disk they were on.")
        } actions: {
            Button("Open Disk Image\u{2026}") { model.openImagePanel() }
        }
    }
}
