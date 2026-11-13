// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "LicenseCore",
    platforms: [.macOS(.v13), .iOS(.v17)],
    products: [.library(name: "LicenseCore", targets: ["LicenseCore"])],
    targets: [
        .target(name: "LicenseCore"),
        .testTarget(name: "LicenseCoreTests", dependencies: ["LicenseCore"]),
    ]
)
