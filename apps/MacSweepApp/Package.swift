// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "MacSweepApp",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .executable(name: "MacSweepApp", targets: ["MacSweepApp"])
    ],
    targets: [
        .executableTarget(
            name: "MacSweepApp",
            path: "Sources/MacSweepApp"
        )
    ]
)
