// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "Wampum",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "WampumQuality", targets: ["WampumQuality"]),
        .executable(name: "WampumDocument", targets: ["WampumDocument"]),
        .executable(name: "Wampum", targets: ["Wampum"]),
        .executable(name: "WampumController", targets: ["WampumController"]),
        .executable(name: "WampumIntegrity", targets: ["WampumIntegrity"]),
        .executable(name: "WampumMCP", targets: ["WampumMCP"]),
        .executable(name: "WampumVerify", targets: ["WampumVerify"]),
        .executable(name: "WampumCLI", targets: ["WampumCLI"])
    ],
    targets: [
        .executableTarget(name: "WampumQuality", dependencies: ["WorkbenchCore"]),
        .executableTarget(name: "WampumDocument", dependencies: ["WorkbenchCore"]),
        .target(name: "WorkbenchCore"),
        .executableTarget(name: "Wampum", dependencies: ["WorkbenchCore"]),
        .executableTarget(name: "WampumController", dependencies: ["WorkbenchCore"]),
        .executableTarget(name: "WampumIntegrity", dependencies: ["WorkbenchCore"]),
        .executableTarget(name: "WampumMCP", dependencies: ["WorkbenchCore"]),
        .executableTarget(name: "WampumVerify", dependencies: ["WorkbenchCore"]),
        .executableTarget(name: "WampumCLI", dependencies: ["WorkbenchCore"]),
        .testTarget(name: "WorkbenchCoreTests", dependencies: ["WorkbenchCore"]),
        .testTarget(name: "WorkbenchAppTests", dependencies: ["Wampum", "WorkbenchCore"], resources: [.copy("Fixtures/CoinDroppaReleaseReview.expected.md")])
    ]
)
