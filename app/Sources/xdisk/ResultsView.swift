import Quartz
import SwiftUI

extension FileItem.State {
    var label: String { switch self { case .existing: "Not deleted"; case .deleted: "Deleted"; case .lost: "Lost"; case .carved: "Found by content" } }
}
struct ChanceBadge: View {
    let chance: FileItem.Chance
    var body: some View {
        // Shape and text carry the meaning; colour only reinforces it.
        Label {
            Text(chance.label)
        } icon: {
            Image(systemName: chance == .high ? "checkmark.circle.fill" : chance == .medium ? "circle.bottomhalf.filled" : chance == .low ? "exclamationmark.triangle" : "xmark.circle")
                .foregroundStyle(chance == .high ? .green : chance == .medium ? .yellow : chance == .low ? .orange : .secondary)
        }
    }
}

struct ResultsView: View {
    @Environment(AppModel.self) private var app
    @Bindable var scan: ScanModel
    @State private var focus: FileItem.ID?
    @State private var showNotes = false

    var body: some View {
        VStack(spacing: 0) {
            status
            Divider()
            filters
            Divider()
            GeometryReader { g in
                HStack(spacing: 0) {
                    table.frame(maxWidth: .infinity, maxHeight: .infinity)
                    Divider()
                    inspector.frame(width: g.size.width < 860 ? 230 : 290).frame(maxHeight: .infinity)
                }
            }
            Divider()
            footer
        }
        .navigationTitle(scan.title)
        .navigationSubtitle(scan.detail)
        .searchable(text: $scan.search, prompt: "Name or folder")
        .toolbar {
            ToolbarItem(placement: .navigation) {
                Button("Back", systemImage: "chevron.left") { app.closeScan() }.disabled(scan.busy).help("Back to disks")
            }
        }
        .sheet(isPresented: .constant(scan.recovering != nil)) { progressSheet }
        .sheet(item: $scan.summary) { SummaryView(summary: $0) }
        .alert("Recovery did not finish", isPresented: .constant(scan.error != nil)) { Button("OK") { scan.error = nil } } message: { Text(scan.error ?? "") }
    }

    private var status: some View {
        HStack(spacing: 12) {
            switch scan.phase {
            case .scanning, .paused:
                VStack(alignment: .leading, spacing: 4) {
                    if let f = scan.fraction { ProgressView(value: f) } else { ProgressView().progressViewStyle(.linear) }
                    Text(line).font(.callout).foregroundStyle(.secondary).monospacedDigit()
                }
                if !scan.isSnapshot { Button(scan.phase == .paused ? "Resume" : "Pause") { scan.togglePause() } }
                Button("Stop") { scan.stop() }.help("Stop and keep what has been found")
            case .finished:
                Image(systemName: scan.complete ? "checkmark.circle.fill" : "stop.circle").foregroundStyle(scan.complete ? .green : .secondary)
                Text(scan.complete ? "Scan complete" : "Scan stopped early") + Text(scan.volumes.isEmpty ? "" : "  \u{2022}  " + scan.volumes.joined(separator: ", ")).foregroundStyle(.secondary)
                Spacer()
            case .failed(let why):
                Image(systemName: "xmark.octagon.fill").foregroundStyle(.red)
                Text(why).lineLimit(3)
                Spacer()
            }
            if !scan.notes.isEmpty {
                Button("^[\(scan.notes.count) note](inflect: true)", systemImage: "info.circle") { showNotes.toggle() }
                    .popover(isPresented: $showNotes, arrowEdge: .bottom) {
                        VStack(alignment: .leading, spacing: 10) { ForEach(scan.notes, id: \.self) { Text($0).fixedSize(horizontal: false, vertical: true) } }.padding().frame(width: 380)
                    }
            }
        }
        .padding(.horizontal, 16).padding(.vertical, 10)
        .frame(minHeight: 52)
    }
    private var line: String {
        if scan.isSnapshot { return "Looking through files: \(scan.checked.formatted()) checked" }
        var s = scan.phase == .paused ? "Paused" : scan.step
        if scan.total > 0 {
            s += ": \(scan.done.formatted(.byteCount(style: .file))) of \(scan.total.formatted(.byteCount(style: .file))) free space"
            if scan.rate > 0 { s += ", \(scan.rate.formatted(.byteCount(style: .file))) per second" }
            if let r = scan.remaining { s += ", about \(r) left" }
            if scan.bad > 0 { s += ", \(scan.bad.formatted(.byteCount(style: .file))) unreadable" }
        }
        return s
    }

    private var filters: some View {
        HStack(spacing: 6) {
            // Large counts or a small screen: drop the icons first, then fall back to a menu.
            ViewThatFits(in: .horizontal) {
                chips(icons: true)
                chips(icons: false)
                Picker("Type", selection: $scan.category) {
                    Text("All \(scan.foundCount.formatted())").tag(Category?.none)
                    ForEach(Category.allCases) { c in Text("\(c.title) \((scan.counts[c] ?? 0).formatted())").tag(Category?.some(c)) }
                }.fixedSize()
            }
            Spacer(minLength: 0)
            Menu("Show", systemImage: "line.3.horizontal.decrease") {
                Toggle("Files that were not deleted (\(scan.existing))", isOn: $scan.showExisting)
                Toggle("Files with no chance (\(scan.hopeless))", isOn: $scan.showHopeless)
            }.fixedSize()
        }
        .padding(.horizontal, 16).padding(.vertical, 8)
    }
    private func chips(icons: Bool) -> some View {
        HStack(spacing: 6) {
            chip("All", icons ? "square.grid.2x2" : nil, scan.foundCount, nil)
            ForEach(Category.allCases) { c in chip(c.title, icons ? c.symbol : nil, scan.counts[c] ?? 0, c) }
        }
    }
    private func chip(_ title: String, _ symbol: String?, _ n: Int, _ c: Category?) -> some View {
        Toggle(isOn: Binding { scan.category == c } set: { if $0 { scan.category = c } }) {
            HStack(spacing: 5) {
                if let symbol { Image(systemName: symbol) }
                Text("\(title) \(n.formatted())").monospacedDigit().lineLimit(1)
            }
        }
        .toggleStyle(.button).controlSize(.small).disabled(n == 0 && scan.category != c)
    }

    private var table: some View {
        Table(scan.shown, selection: $focus, sortOrder: $scan.order) {
            TableColumn("") { f in
                Toggle("Select \(f.name)", isOn: Binding { scan.picked.contains(f.id) } set: { if $0 { scan.picked.insert(f.id) } else { scan.picked.remove(f.id) } })
                    .labelsHidden().disabled(f.chance == .none)
            }.width(20)
            TableColumn("Name", value: \.name) { f in
                Label(f.name, systemImage: (Category(rawValue: f.cat) ?? .other).symbol).lineLimit(1).truncationMode(.middle).help(f.name)
            }.width(min: 130, ideal: 180)
            TableColumn("Chance", value: \.chance) { f in ChanceBadge(chance: f.chance).help(f.why) }.width(64)
            TableColumn("Size", value: \.size) { f in Text(f.size.formatted(.byteCount(style: .file))).monospacedDigit() }.width(72)
            TableColumn("Modified", value: \.sortDate) { f in Text(f.date?.formatted(date: .numeric, time: .shortened) ?? "\u{2013}").monospacedDigit() }.width(min: 130, ideal: 130)
            TableColumn("Folder", value: \.path) { f in Text(f.path.isEmpty ? "/" : f.path).lineLimit(1).truncationMode(.head).foregroundStyle(.secondary).help(f.path) }.width(min: 60, ideal: 110)
        }
        .overlay {
            if scan.shown.isEmpty && !scan.busy {
                ContentUnavailableView("Nothing to show", systemImage: "magnifyingglass", description: Text(
                    !scan.search.isEmpty || scan.category != nil ? "No file matches the filter."
                        : scan.hopeless > 0 ? "\(scan.hopeless) deleted files were found, but their contents are gone. The Show menu lists them."
                        : scan.isSnapshot ? "No missing files were found here. The notes say what was searched." : "No deleted files were found."))
            }
        }
    }

    @ViewBuilder private var inspector: some View {
        if let f = scan.shown.first(where: { $0.id == focus }) {
            VStack(alignment: .leading, spacing: 10) {
                PreviewPane(scan: scan, file: f).id(f.id).frame(maxWidth: .infinity, maxHeight: .infinity)
                Text(f.name).font(.headline).lineLimit(2).textSelection(.enabled)
                ChanceBadge(chance: f.chance)
                Text(f.why).font(.callout).fixedSize(horizontal: false, vertical: true)
                Text("\(f.state.label), \(f.fs)").font(.callout).foregroundStyle(.secondary)
            }.padding(14)
        } else {
            ContentUnavailableView("No file selected", systemImage: "eye", description: Text("Click a file to preview it."))
        }
    }

    private var footer: some View {
        HStack {
            Button("Select All Shown") { scan.picked.formUnion(scan.shown.lazy.filter { $0.chance != .none }.map(\.id)) }.disabled(scan.shown.isEmpty)
            Button("Select None") { scan.picked = [] }.disabled(scan.picked.isEmpty)
            Spacer()
            if scan.busy && !scan.picked.isEmpty { Text("Stop the scan or let it finish to recover.").foregroundStyle(.secondary) }
            if !scan.picked.isEmpty { Text("\(scan.picked.count.formatted()) selected, \(scan.pickedSize.formatted(.byteCount(style: .file)))").monospacedDigit() }
            Button("Recover\u{2026}") { chooseFolder() }.buttonStyle(.borderedProminent).disabled(scan.picked.isEmpty || scan.busy)
        }.padding(.horizontal, 16).padding(.vertical, 10)
    }
    private func chooseFolder() {
        // `xdisk -RecoverTo FOLDER` answers the question in advance.
        if let d = UserDefaults.standard.string(forKey: "RecoverTo") { return scan.recover(to: URL(fileURLWithPath: d)) }
        let p = NSOpenPanel()
        (p.canChooseFiles, p.canChooseDirectories, p.canCreateDirectories) = (false, true, true)
        p.message = "Choose a folder on a different disk from the one you are recovering."
        p.prompt = "Recover Here"
        Task { if let u = await p.pick() { scan.recover(to: u) } }
    }
    private var progressSheet: some View {
        let e = scan.recovering
        return VStack(alignment: .leading, spacing: 12) {
            Text("Recovering files").font(.headline)
            ProgressView(value: Double(e?.done ?? 0), total: Double(max(e?.total ?? 1, 1)))
            Text("\(e?.files ?? 0) of \(e?.count ?? scan.picked.count)  \(e?.name ?? "")").font(.callout).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle).monospacedDigit()
            HStack { Spacer(); Button("Stop") { scan.stopRecovery() } }
        }.padding(20).frame(width: 420).interactiveDismissDisabled()
    }
}

struct SummaryView: View {
    @Environment(\.dismiss) private var dismiss
    let summary: RecoverySummary
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(summary.stopped ? "Recovery stopped" : "Recovery finished").font(.headline)
            Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 8) {
                row(summary.verified, "checkmark.circle.fill", .green, "verified: the file structure is complete")
                row(summary.unchecked, "circle.bottomhalf.filled", .yellow, "recovered, but this type cannot be checked. Open them to be sure.")
                row(summary.damaged, "exclamationmark.triangle.fill", .orange, "damaged: saved, but parts are missing or overwritten")
                row(summary.failed, "xmark.circle.fill", .red, "could not be saved")
            }
            Text("Details are in recovery-report.csv.").font(.callout).foregroundStyle(.secondary)
            HStack {
                Spacer()
                Button("Close") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([summary.folder]); dismiss() }.keyboardShortcut(.defaultAction)
            }
        }.padding(20).frame(width: 440)
    }
    @ViewBuilder private func row(_ n: Int, _ symbol: String, _ color: Color, _ text: String) -> some View {
        if n > 0 {
            GridRow(alignment: .firstTextBaseline) { Image(systemName: symbol).foregroundStyle(color); Text(n.formatted()).monospacedDigit().gridColumnAlignment(.trailing); Text(text) }
        }
    }
}

struct PreviewPane: View {
    let scan: ScanModel
    let file: FileItem
    @State private var url: URL?
    @State private var message: String?
    @State private var approved = false
    private let limit: Int64 = 200 << 20

    var body: some View {
        Group {
            if let url { QuickLook(url: url) }
            else if let message { Text(message).foregroundStyle(.secondary).multilineTextAlignment(.center) }
            else if scan.busy { Text("Previews are available once the scan ends or is stopped.").foregroundStyle(.secondary).multilineTextAlignment(.center) }
            else if file.chance == .none { Text("There is nothing left to preview.").foregroundStyle(.secondary) }
            else if file.size > limit && !approved { Button("Preview \(file.size.formatted(.byteCount(style: .file)))") { approved = true } }
            else { ProgressView() }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(.quaternary.opacity(0.4), in: .rect(cornerRadius: 8))
        .task(id: "\(approved)\(scan.busy)") {
            guard url == nil, !scan.busy, file.chance != .none, file.size <= limit || approved else { return }
            do {
                // Skip files the user is only arrowing past.
                try await Task.sleep(for: .milliseconds(200))
                let u = try await scan.preview(file)
                if !Task.isCancelled { url = u }
            } catch { if !Task.isCancelled { message = error is CancellationError ? "Permission is needed to read the disk." : error.localizedDescription } }
        }
    }
}

struct QuickLook: NSViewRepresentable {
    let url: URL
    func makeNSView(context: Context) -> QLPreviewView {
        let v = QLPreviewView(frame: .zero, style: .compact)!
        v.shouldCloseWithWindow = false
        v.previewItem = url as NSURL
        return v
    }
    func updateNSView(_ v: QLPreviewView, context: Context) {}
    static func dismantleNSView(_ v: QLPreviewView, coordinator: ()) { v.close() }
}
