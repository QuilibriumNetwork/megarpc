// swift-tools-version:5.9
// megarpc's private queries for iOS (and macOS): the Rust client in process, its Swift bindings,
// and a URLProtocol that answers JSON-RPC to `PrivateRPC.url` inside the app, so SDKs built on
// URLSession work unchanged. Build the XCFramework first: scripts/build.sh.
import PackageDescription

let package = Package(
    name: "MegarpcPrivate",
    platforms: [.iOS(.v15), .macOS(.v12)],
    products: [
        .library(name: "MegarpcPrivate", targets: ["MegarpcPrivate"]),
    ],
    targets: [
        .binaryTarget(name: "MegarpcPrivateFFI", path: "MegarpcPrivateFFI.xcframework"),
        .target(
            name: "MegarpcPrivate",
            dependencies: ["MegarpcPrivateFFI"],
            linkerSettings: [
                .linkedFramework("Security"),
                .linkedFramework("SystemConfiguration"),
                .linkedFramework("CoreFoundation"),
            ]
        ),
        .testTarget(name: "MegarpcPrivateTests", dependencies: ["MegarpcPrivate"]),
    ]
)
