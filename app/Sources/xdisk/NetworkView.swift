import SwiftUI

/// An account on a NAS or server. Lives in memory only; nothing is written to disk.
struct Login: Hashable {
    var host = "", user = "", password = ""
    var port = 22
    var address: String { "ssh://" + (user.isEmpty ? "" : "\(user)@") + (host.contains(":") ? "[\(host)]" : host) + (port == 22 ? "" : ":\(port)") }
    var env: [String: String] { password.isEmpty ? [:] : ["XDISK_SSH_PASSWORD": password] }

    @MainActor private static var used: [String: Login] = [:]
    @MainActor func remember() { Self.used[address] = self }
    @MainActor static func known(for source: String) -> Login? { used.first { source.hasPrefix($0.key + "/") }?.value }
}

struct Share: Identifiable, Hashable {
    let url: URL
    let kind: String
    var id: URL { url }
    static func all() -> [Share] {
        let keys: [URLResourceKey] = [.volumeIsLocalKey, .volumeTypeNameKey]
        return (FileManager.default.mountedVolumeURLs(includingResourceValuesForKeys: keys, options: []) ?? []).compactMap { u in
            guard let v = try? u.resourceValues(forKeys: Set(keys)), v.volumeIsLocal == false else { return nil }
            let type = v.volumeTypeName ?? ""
            // The automounter's own placeholders.
            return type == "autofs" ? nil : Share(url: u, kind: type == "smbfs" ? "SMB" : type == "nfs" ? "NFS" : type == "afpfs" ? "AFP" : type == "webdav" ? "WebDAV" : type)
        }
    }
}

@MainActor @Observable
final class NetworkModel {
    var login = Login() { didSet { if login != oldValue { disks = nil; picked = [] } } }
    private(set) var disks: [RemoteDisk]?
    private(set) var connecting = false
    var picked: Set<RemoteDisk.ID> = []
    var server = "smb://"

    func connect() async throws {
        login.host = login.host.trimmingCharacters(in: .whitespaces)
        login.user = login.user.trimmingCharacters(in: .whitespaces)
        connecting = true
        defer { connecting = false }
        let l = login
        var found: [RemoteDisk]?
        try await Engine().run(["remote", "--source", l.address], env: l.env) { for e in $0 where e.t == "remote" { found = e.disks } }
        guard l == login else { return }
        l.remember()
        // Volumes first: that is where the files are. The biggest is the likely one.
        disks = (found ?? []).sorted { ($0.isTop ? 0 : 1, -$0.size) < ($1.isTop ? 0 : 1, -$1.size) }
        picked = Set(disks?.first { $0.isTop && $0.mount != "/" }.map { [$0.id] } ?? [])
    }
    func source() -> ScanSource {
        let all = (disks ?? []).filter { picked.contains($0.id) }.map { ScanSource.remote(login, path: $0.path) }
        return .several(all, title: "\(login.host): \(all.count) disks")
    }
}

struct NetworkView: View {
    @Environment(AppModel.self) private var model
    @Bindable var network: NetworkModel
    @State private var shares = Share.all()

    var body: some View {
        Form {
            Section {
                ForEach(shares) { s in
                    HStack {
                        VStack(alignment: .leading) {
                            Text(s.url.lastPathComponent)
                            Text("\(s.kind), \(s.url.path)").font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Find Deleted Files") { model.search(share: s.url) }
                    }
                }
                HStack {
                    TextField("Server", text: $network.server, prompt: Text("smb://nas.local/photos")).onSubmit(open)
                    Button("Connect", action: open).disabled(address == nil)
                }
            } header: { Text("Shared Folders (SMB, NFS, AFP)") } footer: {
                Text("Searches the share\u{2019}s recycle bins and snapshots. A share only hands out files, so no app can see past those from here. For files that are really gone, read the NAS\u{2019}s own disks below.")
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            Section {
                TextField("Address", text: $network.login.host, prompt: Text("nas.local or 192.168.1.20"))
                TextField("User", text: $network.login.user, prompt: Text("An administrator of the NAS"))
                SecureField("Password", text: $network.login.password, prompt: Text("Leave empty to use your SSH keys"))
                TextField("Port", value: $network.login.port, format: .number.grouping(.never))
                HStack {
                    Text("Needs SSH, which you turn on in the NAS\u{2019}s settings. xdisk only reads, and forgets the password when it quits.").font(.callout).foregroundStyle(.secondary)
                    Spacer(minLength: 20)
                    if network.connecting { ProgressView().controlSize(.small) }
                    Button("Show Disks") {
                        Task { do { try await network.connect() } catch { model.error = error.localizedDescription } }
                    }.disabled(network.login.host.isEmpty || network.connecting)
                }
            } header: { Text("NAS or Linux Server (SSH)") }
            if let disks = network.disks {
                Section("Disks of \(network.login.host)") {
                    ForEach(disks) { d in
                        Toggle(isOn: Binding { network.picked.contains(d.id) } set: { if $0 { network.picked.insert(d.id) } else { network.picked.remove(d.id) } }) {
                            Text("\(d.name.isEmpty ? (d.path as NSString).lastPathComponent : d.name), \(d.size.formatted(.byteCount(style: .file)))")
                            Text(d.detail)
                        }
                    }
                    if disks.isEmpty { Text("This computer listed no disks.").foregroundStyle(.secondary) }
                }
                Section {
                    HStack {
                        Text("Stop using the NAS until the files are back, and recover to a disk of this Mac. Choose several only if the array no longer starts.").font(.callout).foregroundStyle(.secondary)
                        Spacer(minLength: 20)
                        Button("Quick Scan") { scan(quick: true) }
                        Button("Deep Scan") { scan(quick: false) }.buttonStyle(.borderedProminent)
                    }.disabled(network.picked.isEmpty)
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Network & NAS")
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.didMountNotification)) { _ in shares = Share.all() }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.didUnmountNotification)) { _ in shares = Share.all() }
    }

    /// Finder does the connecting: it knows the keychain and asks for the password itself.
    private var address: URL? {
        guard let u = URL(string: network.server.trimmingCharacters(in: .whitespaces)), let s = u.scheme?.lowercased(), ["smb", "nfs", "afp"].contains(s), u.host()?.isEmpty == false else { return nil }
        return u
    }
    private func open() { if let address { NSWorkspace.shared.open(address) } }
    private func scan(quick: Bool) {
        let s = network.source()
        model.scan({ s }, quick: quick)
    }
}
