// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "PS5助手",
    platforms: [.macOS(.v13)],
    products: [
        .executable(name: "elnino-dns", targets: ["PS5助手"])
    ],
    targets: [
        .executableTarget(name: "PS5助手", path: "Sources/PS5助手")
    ]
)
