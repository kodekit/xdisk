import SwiftUI

/// Disks that belong together: which ones, and how.
@MainActor @Observable
final class RaidModel {
    enum Mode: Hashable { case automatic, manual }
    enum Level: String, CaseIterable, Identifiable {
        case raid0, raid1, raid4, raid5, raid6, raid10, linear
        var id: Self { self }
        var title: String { self == .linear ? "Spanned (JBOD)" : "RAID \(rawValue.dropFirst(4))" }
        /// Name in a layout, and what to call it.
        var layouts: [(String, String)] {
            switch self {
            case .raid5: [("ls", "Left-symmetric (Linux, most NAS)"), ("la", "Left-asymmetric (many controllers)"), ("rs", "Right-symmetric"), ("ra", "Right-asymmetric")]
            case .raid6: [("ls", "Left-symmetric (Linux, most NAS)"), ("la", "Left-asymmetric"), ("rs", "Right-symmetric"), ("ra", "Right-asymmetric")]
            case .raid10: [("n2", "Near, 2 copies"), ("f2", "Far, 2 copies"), ("o2", "Offset, 2 copies")]
            default: [("-", "Standard")]
            }
        }
        var striped: Bool { self != .raid1 && self != .linear }
        var spare: Int { switch self { case .raid4, .raid5, .raid10: 1; case .raid6: 2; case .raid1: 8; default: 0 } }
    }
    var picked: Set<Disk.ID> = [] { didSet { reset() } }
    var images: [URL] = [] { didSet { reset() } }
    var mode = Mode.automatic
    var level = Level.raid5 { didSet { layout = level.layouts[0].0; missing = min(missing, level.spare) } }
    var layout = "ls"
    var stripe = 64
    var start = 0
    /// Positions in the array: an index into the members, or nil for a missing disk.
    var order: [Int?] = []
    var missing = 0 { didSet { resize() } }

    private(set) var volumes: [Assembled] = []
    private(set) var layouts: [Layout] = []
    private(set) var notes: [String] = []
    private(set) var checked = false
    private(set) var step: String?
    var choice: Layout.ID?
    @ObservationIgnored private var engine: Engine?

    private enum Member {
        case disk(Disk), image(URL)
        var name: String { switch self { case .disk(let d): "\(d.name) (\(d.id))"; case .image(let u): u.lastPathComponent } }
        func open() async throws -> ScanSource {
            switch self { case .disk(let d): try await .device(d.id, title: d.name); case .image(let u): try await .image(u) }
        }
    }
    private func members(_ disks: [Disk]) -> [Member] { disks.filter { picked.contains($0.id) }.map(Member.disk) + images.map(Member.image) }
    func names(_ disks: [Disk]) -> [String] { members(disks).map(\.name) }
    var count: Int { picked.count + images.count }
    private func reset() {
        (volumes, layouts, notes, checked, choice) = ([], [], [], false, nil)
        resize()
    }
    private func resize() { order = (0..<count).map { $0 } + Array(repeating: nil, count: missing) }

    /// The layout in the engine's words.
    var spec: String {
        switch mode {
        // Layouts were offered and declined: keep the disks apart.
        case .automatic: choice ?? (layouts.isEmpty ? "" : "none")
        case .manual:
            [level.rawValue, layout, "\(level.striped ? stripe : 64)K", order.map { $0.map(String.init) ?? "-" }.joined(separator: "/")].joined(separator: ",") + (start > 0 ? ",+\(start)K" : "")
        }
    }
    var ready: Bool {
        guard count > 1 else { return false }
        return mode == .automatic || Set(order.compactMap { $0 }).count == count && order.filter { $0 == nil }.count <= level.spare
    }
    func source(_ disks: [Disk]) async throws -> ScanSource {
        let title = volumes.first?.title ?? layouts.first { $0.spec == choice }?.title ?? (mode == .manual ? level.title : "\(count) disks")
        return .several(try await parts(disks), title: title, raid: spec)
    }
    func check(_ disks: [Disk]) async throws {
        step = "Reading the disks"
        defer { step = nil; engine = nil }
        let src = try await ScanSource.several(parts(disks), title: "Check")
        let e = Engine()
        engine = e
        try await e.run(["raid"] + src.args, devices: src.handles, env: src.env) { [weak self] events in
            for e in events {
                if e.t == "phase" { self?.step = e.name }
                if e.t == "raid" {
                    self?.volumes = e.volumes ?? []
                    self?.layouts = Array((e.layouts ?? []).prefix(6))
                    self?.notes = e.notes ?? []
                    self?.choice = self?.layouts.first { $0.sure }?.spec
                    self?.checked = true
                }
            }
        }
    }
    private func parts(_ disks: [Disk]) async throws -> [ScanSource] {
        var v: [ScanSource] = []
        for m in members(disks) { v.append(try await m.open()) }
        return v
    }
    func stop() { engine?.stop() }
}

struct RaidView: View {
    @Environment(AppModel.self) private var model
    @Bindable var raid: RaidModel

    var body: some View {
        ScrollViewReader { view in
            Form {
                Section {
                    Text("Connect the disks of the array to this Mac, or use images of them, and choose all that you have. One or two may be missing if the array had redundancy.").foregroundStyle(.secondary)
                }
                Section {
                    ForEach(model.disks.filter { !$0.isInternal || $0.isImage }) { d in
                        Toggle(isOn: Binding { raid.picked.contains(d.id) } set: { if $0 { raid.picked.insert(d.id) } else { raid.picked.remove(d.id) } }) {
                            Text(d.name)
                            Text("\(d.id), \(d.size.formatted(.byteCount(style: .file)))")
                        }
                    }
                    ForEach(raid.images, id: \.self) { u in
                        LabeledContent {
                            Button("Remove") { raid.images.removeAll { $0 == u } }
                        } label: {
                            Text(u.lastPathComponent)
                            Text(u.deletingLastPathComponent().path)
                        }
                    }
                    if model.disks.allSatisfy({ $0.isInternal && !$0.isImage }) && raid.images.isEmpty { Text("No external disks are connected.").foregroundStyle(.secondary) }
                } header: { Text("Disks") } footer: {
                    HStack { Spacer(); Button("Add Images\u{2026}") { addImages() } }
                }
                Section("How They Belong Together") {
                    Picker("Settings", selection: $raid.mode) {
                        Text("Find out from the disks").tag(RaidModel.Mode.automatic)
                        Text("Enter by hand").tag(RaidModel.Mode.manual)
                    }
                    if raid.mode == .automatic { automatic } else { manual(raid.names(model.disks)) }
                }
            }
            .formStyle(.grouped)
            .onChange(of: raid.checked) { if raid.checked { withAnimation { view.scrollTo("found", anchor: .top) } } }
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            VStack(spacing: 0) {
                Divider()
                HStack {
                    if raid.mode == .automatic {
                        Button("Check") {
                            Task { do { try await raid.check(model.disks) } catch is CancellationError {} catch { model.error = error.localizedDescription } }
                        }.disabled(raid.count < 2 || raid.step != nil).help("Find out how the disks belong together")
                    }
                    Spacer(minLength: 20)
                    Group {
                        Button("Quick Scan") { scan(quick: true) }.help("Reads file system records only. A good test that the settings are right.")
                        Button("Deep Scan") { scan(quick: false) }.buttonStyle(.borderedProminent).help("Finds deleted files by name and by content in the assembled volume.")
                    }.disabled(!raid.ready || raid.step != nil)
                }
                .padding(.horizontal, 16).padding(.vertical, 10)
            }.background(.bar)
        }
        .navigationTitle("RAID & Multiple Disks")
        .navigationSubtitle(raid.count == 0 ? "" : "\(raid.count) chosen")
    }

    @ViewBuilder private var automatic: some View {
        if let step = raid.step {
            HStack {
                ProgressView().controlSize(.small)
                Text(step).foregroundStyle(.secondary)
                Spacer()
                Button("Stop") { raid.stop() }
            }
        } else {
            Text("Linux, Synology, QNAP and LVM arrays describe themselves. For others, xdisk compares the contents.").foregroundStyle(.secondary).id("found")
        }
        if raid.checked {
            ForEach(raid.volumes, id: \.self) { v in LabeledContent(v.title, value: v.size.formatted(.byteCount(style: .file))) }
            if !raid.layouts.isEmpty {
                Picker("Best matches", selection: $raid.choice) {
                    Text("Scan the disks separately").tag(Layout.ID?.none)
                    ForEach(raid.layouts) { l in
                        Text("\(l.title), \(l.arrangement)\(l.sure ? "" : " (uncertain)"): \(l.files) test files open").tag(Layout.ID?.some(l.spec))
                    }
                }.pickerStyle(.inline)
            } else if raid.volumes.isEmpty {
                Text("The disks show no sign of belonging together. If you know the settings, enter them by hand.")
            }
            ForEach(raid.notes, id: \.self) { Text($0).font(.callout).foregroundStyle(.secondary) }
        }
    }

    @ViewBuilder private func manual(_ names: [String]) -> some View {
        Picker("Type", selection: $raid.level) { ForEach(RaidModel.Level.allCases) { Text($0.title).tag($0) } }
        if raid.level.layouts.count > 1 {
            Picker("Arrangement", selection: $raid.layout) { ForEach(raid.level.layouts, id: \.0) { Text($0.1).tag($0.0) } }
        }
        if raid.level.striped {
            Picker("Stripe size", selection: $raid.stripe) { ForEach([4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048], id: \.self) { Text($0 < 1024 ? "\($0) KB" : "\($0 / 1024) MB").tag($0) } }
        }
        if raid.level.spare > 0 {
            Stepper("Missing disks: \(raid.missing)", value: $raid.missing, in: 0...raid.level.spare)
        }
        ForEach(raid.order.indices, id: \.self) { i in
            Picker("Disk \(i + 1)", selection: Binding { i < raid.order.count ? raid.order[i] : nil } set: { if i < raid.order.count { raid.order[i] = $0 } }) {
                ForEach(names.indices, id: \.self) { Text(names[$0]).tag(Int?.some($0)) }
                if raid.level.spare > 0 { Text("Missing").tag(Int?.none) }
            }
        }
        TextField("Data starts at (KB)", value: $raid.start, format: .number)
        if raid.count > 1 && !raid.ready { Text("Use every disk exactly once.").foregroundStyle(.orange) }
    }

    private func scan(quick: Bool) {
        let disks = model.disks
        model.scan({ try await raid.source(disks) }, quick: quick)
    }
    private func addImages() {
        let p = NSOpenPanel()
        p.allowsMultipleSelection = true
        p.message = "Choose the images of the array\u{2019}s disks."
        p.prompt = "Add"
        Task { if await p.pick() != nil { raid.images += p.urls.filter { !raid.images.contains($0) } } }
    }
}
