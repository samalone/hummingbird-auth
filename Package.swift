// swift-tools-version: 6.2

import PackageDescription

let package = Package(
    name: "hummingbird-auth",
    platforms: [
        .macOS(.v15),
    ],
    products: [
        .library(name: "HummingbirdAuthCore", targets: ["HummingbirdAuthCore"]),
        .library(name: "HummingbirdAuth", targets: ["HummingbirdAuth"]),
        .library(name: "HummingbirdAuthViews", targets: ["HummingbirdAuthViews"]),
        .library(name: "HummingbirdAuthOAuth", targets: ["HummingbirdAuthOAuth"]),
    ],
    dependencies: [
        .package(url: "https://github.com/hummingbird-project/hummingbird.git", from: "2.0.0"),
        .package(url: "https://github.com/hummingbird-project/hummingbird-fluent.git", from: "2.0.0"),
        // FluentSQL, for the one query Fluent cannot express portably: matching
        // an email address whatever its case (`FluentAuthUser.findByEmail`).
        .package(url: "https://github.com/vapor/fluent-kit.git", from: "1.48.0"),
        // The edgewoodsailing fork of brokenhandsio/swift-webauthn, pinned to an exact
        // fork tag. Fixes go upstream as PRs; the fork carries them if upstream is slow.
        // The fork is based on upstream 1.0.0-beta.4, which needs swift-tools 6.3 to build.
        // Since `edgewood.3` it leaves RS1 (SHA-1) out of the default algorithm lists, exposes the
        // credential's COSE algorithm, and adds a per-call `allowedAlgorithms` policy to
        // `finishAuthentication`. `edgewood.4` verifies each RSA algorithm with its own digest
        // and rejects RSA keys shorter than 2048 bits. `edgewood.5` can verify ML-DSA-65 and
        // ML-DSA-87 (RFC 9964), which an app has to ask for, and needs swift-crypto 4.5.1.
        .package(url: "https://github.com/edgewoodsailing/swift-webauthn.git", exact: "1.0.0-beta.4-edgewood.5"),
        .package(url: "https://github.com/samalone/Plot.git", branch: "samalone/all-fixes"),
        .package(url: "https://github.com/samalone/plot-htmx.git", branch: "main"),
        .package(url: "https://github.com/vapor/fluent-sqlite-driver.git", from: "4.0.0"),
        // swift-crypto provides a portable CSPRNG (wraps SecRandomCopyBytes
        // on Apple, getrandom(2)/urandom on Linux) so the same code builds
        // for macOS dev and Linux containers.
        .package(url: "https://github.com/apple/swift-crypto.git", "2.0.0"..<"6.0.0"),
    ],
    targets: [
        // Layer 1: Protocols, configuration, view models, and plain DTOs.
        // No Fluent dependency — Core is intentionally runtime-framework-free
        // so it can be imported by non-Fluent callers.
        .target(
            name: "HummingbirdAuthCore",
            dependencies: [
                .product(name: "Hummingbird", package: "hummingbird"),
                .product(name: "Crypto", package: "swift-crypto"),
            ]
        ),

        // Layer 2: Fluent models, services, middleware, route installers
        .target(
            name: "HummingbirdAuth",
            dependencies: [
                "HummingbirdAuthCore",
                .product(name: "Hummingbird", package: "hummingbird"),
                .product(name: "HummingbirdFluent", package: "hummingbird-fluent"),
                .product(name: "FluentSQL", package: "fluent-kit"),
                .product(name: "WebAuthn", package: "swift-webauthn"),
            ]
        ),

        // Layer 3: Plot HTML components for login, registration, admin
        .target(
            name: "HummingbirdAuthViews",
            dependencies: [
                "HummingbirdAuthCore",
                .product(name: "Plot", package: "Plot"),
                .product(name: "PlotHTMX", package: "plot-htmx"),
            ]
        ),

        // Layer 4: OAuth 2.1 authorization server
        .target(
            name: "HummingbirdAuthOAuth",
            dependencies: [
                "HummingbirdAuth",
                .product(name: "Hummingbird", package: "hummingbird"),
                .product(name: "HummingbirdFluent", package: "hummingbird-fluent"),
            ]
        ),

        .testTarget(
            name: "HummingbirdAuthTests",
            dependencies: [
                "HummingbirdAuth",
                "HummingbirdAuthCore",
                "HummingbirdAuthOAuth",
                "HummingbirdAuthViews",
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "FluentSQLiteDriver", package: "fluent-sqlite-driver"),
                .product(name: "HummingbirdTesting", package: "hummingbird"),
                .product(name: "Plot", package: "Plot"),
                .product(name: "WebAuthn", package: "swift-webauthn"),
            ]
        ),
    ]
)
