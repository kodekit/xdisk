// swift-tools-version:5.10
import PackageDescription

let package = Package(
    name: "xdisk",
    platforms: [.macOS(.v14)],
    targets: [
        .target(name: "CSupport"),
        .executableTarget(name: "xdisk", dependencies: ["CSupport"]),
    ]
)
