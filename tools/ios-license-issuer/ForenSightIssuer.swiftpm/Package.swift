// swift-tools-version: 5.9
// Xcode app package (open this folder in Xcode). AppleProductTypes is Xcode-only.
import AppleProductTypes
import PackageDescription

let package = Package(
    name: "ForenSightIssuer",
    platforms: [.iOS("17.0")],
    products: [
        .iOSApplication(
            name: "ForenSight Issuer",
            targets: ["AppModule"],
            bundleIdentifier: "com.priyanshumalik.forensight.issuer",
            teamIdentifier: "",
            displayVersion: "1.0",
            bundleVersion: "1",
            appIcon: .placeholder(icon: .lock),
            accentColor: .presetColor(.cyan),
            supportedDeviceFamilies: [.phone],
            supportedInterfaceOrientations: [.portrait],
            capabilities: [
                .faceID(purposeString: "Face ID unlocks the licence signing key, which never leaves this iPhone."),
            ]
        ),
    ],
    dependencies: [.package(path: "../LicenseCore")],
    targets: [
        .executableTarget(
            name: "AppModule",
            dependencies: [.product(name: "LicenseCore", package: "LicenseCore")],
            path: "."
        ),
    ]
)
