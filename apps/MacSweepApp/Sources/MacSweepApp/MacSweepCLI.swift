import Foundation

enum MacSweepCLIError: LocalizedError {
    case binaryNotFound
    case commandFailed(status: Int32, stderr: String)

    var errorDescription: String? {
        switch self {
        case .binaryNotFound:
            return "Could not locate the `macsweep` CLI binary. Run scripts/bundle_app.sh or build with `cargo build --release`."
        case .commandFailed(let status, let stderr):
            return "macsweep exited with status \(status): \(stderr.trimmingCharacters(in: .whitespacesAndNewlines))"
        }
    }
}

struct MacSweepCLI: Sendable {
    static func resolveBinary() -> URL? {
        let fm = FileManager.default
        // 1. Embedded right beside the app executable inside MacSweep.app/Contents/MacOS/
        if let exeURL = Bundle.main.executableURL {
            let embedded = exeURL.deletingLastPathComponent().appendingPathComponent("macsweep")
            if fm.isExecutableFile(atPath: embedded.path) {
                return embedded
            }
        }
        // 2. Development repo release binary fallback
        let home = fm.homeDirectoryForCurrentUser.path
        let candidates = [
            "\(home)/Code/macsweep/target/release/macsweep",
            "\(home)/.cargo/bin/macsweep",
            "/opt/homebrew/bin/macsweep",
            "/usr/local/bin/macsweep",
        ]
        for path in candidates where fm.isExecutableFile(atPath: path) {
            return URL(fileURLWithPath: path)
        }
        return nil
    }

    static func scan() throws -> ScanReport {
        let data = try run(args: ["scan", "--json"])
        return try JSONDecoder().decode(ScanReport.self, from: data)
    }

    static func audit() throws -> AuditReport {
        let data = try run(args: ["audit", "--json"])
        return try JSONDecoder().decode(AuditReport.self, from: data)
    }

    static func clean(ids: [String], useTrash: Bool) throws -> [ActionResult] {
        var args = ["clean", "--id", ids.joined(separator: ","), "--apply", "--yes", "--json"]
        if useTrash {
            args.append("--trash")
        }
        let data = try run(args: args)
        return try JSONDecoder().decode([ActionResult].self, from: data)
    }

    private static func run(args: [String]) throws -> Data {
        guard let bin = resolveBinary() else {
            throw MacSweepCLIError.binaryNotFound
        }
        let process = Process()
        process.executableURL = bin
        process.arguments = args

        let stdout = Pipe()
        let stderr = Pipe()
        process.standardOutput = stdout
        process.standardError = stderr

        try process.run()

        // Read both pipes concurrently to avoid deadlocks on large outputs.
        nonisolated(unsafe) var outData = Data()
        nonisolated(unsafe) var errData = Data()
        let group = DispatchGroup()

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            outData = stdout.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            errData = stderr.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }

        group.wait()
        process.waitUntilExit()

        guard process.terminationStatus == 0 else {
            let errText = String(data: errData, encoding: .utf8) ?? ""
            throw MacSweepCLIError.commandFailed(status: process.terminationStatus, stderr: errText)
        }
        return outData
    }
}
