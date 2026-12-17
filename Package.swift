// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "clairveil-ios",
    platforms: [.iOS(.v15)],
    products: [
        .library(name: "ClairveilCore", targets: ["ClairveilCore"]),
        .library(name: "ClairveilOnDeviceProver", targets: ["ClairveilOnDeviceProver"])
    ],
    dependencies: [
        .package(url: "https://github.com/attaswift/BigInt.git", .upToNextMajor(from: "5.3.0")),
        .package(url: "https://github.com/krzyzanowskim/CryptoSwift.git", .upToNextMajor(from: "1.5.1"))
    ],
    targets: [
        .target(
            name: "ClairveilCore",
            dependencies: [
                .product(name: "BigInt", package: "BigInt"),
                .product(name: "CryptoSwift", package: "CryptoSwift")
            ]
        ),
        .target(
            name: "ClairveilOnDeviceProver",
            dependencies: ["ClairveilCore", "Auditfieldprover"],
            linkerSettings: [.linkedLibrary("resolv")]
        ),
        .binaryTarget(
            name: "Auditfieldprover",
            path: "Frameworks/Auditfieldprover.xcframework"
        ),
        .testTarget(
            name: "ClairveilCoreTests",
            dependencies: ["ClairveilCore"],
            resources: [.copy("Fixtures")]
        ),
        .testTarget(
            name: "ClairveilOnDeviceProverTests",
            dependencies: ["ClairveilOnDeviceProver", "ClairveilCore", .product(name: "BigInt", package: "BigInt")]
        )
    ]
)
