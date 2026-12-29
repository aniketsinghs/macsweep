import Foundation
import SwiftUI

enum SafetyTier: String, Codable, CaseIterable, Identifiable, Sendable {
    case quickWin = "quick_win"
    case regenerable = "regenerable"
    case review = "review"
    case system = "system"

    var id: String { rawValue }

    var label: String {
        switch self {
        case .quickWin: "Quick Win"
        case .regenerable: "Regenerable"
        case .review: "Review"
        case .system: "System"
        }
    }

    var color: Color {
        switch self {
        case .quickWin: .green
        case .regenerable: .cyan
        case .review: .orange
        case .system: .secondary
        }
    }
}

enum ActionKind: Codable, Sendable, Equatable {
    case removeDir
    case removeChildren
    case trash
    case nativeCommand(program: String, args: [String])
    case manualGuidance(instructions: String)

    enum CodingKeys: String, CodingKey {
        case type, program, args, instructions
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try c.decode(String.self, forKey: .type)
        switch kind {
        case "remove_dir": self = .removeDir
        case "remove_children": self = .removeChildren
        case "trash": self = .trash
        case "native_command":
            let prog = try c.decode(String.self, forKey: .program)
            let args = try c.decode([String].self, forKey: .args)
            self = .nativeCommand(program: prog, args: args)
        case "manual_guidance":
            let msg = try c.decode(String.self, forKey: .instructions)
            self = .manualGuidance(instructions: msg)
        default:
            self = .manualGuidance(instructions: "Unsupported action: \(kind)")
        }
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .removeDir:
            try c.encode("remove_dir", forKey: .type)
        case .removeChildren:
            try c.encode("remove_children", forKey: .type)
        case .trash:
            try c.encode("trash", forKey: .type)
        case .nativeCommand(let program, let args):
            try c.encode("native_command", forKey: .type)
            try c.encode(program, forKey: .program)
            try c.encode(args, forKey: .args)
        case .manualGuidance(let instructions):
            try c.encode("manual_guidance", forKey: .type)
            try c.encode(instructions, forKey: .instructions)
        }
    }

    var isManual: Bool {
        if case .manualGuidance = self { return true }
        return false
    }

    func description(useTrash: Bool) -> String {
        switch self {
        case .removeDir: useTrash ? "Move folder to Trash" : "Delete folder"
        case .removeChildren: useTrash ? "Move contents to Trash" : "Clear contents"
        case .trash: "Move to Trash"
        case .nativeCommand(let program, let args): "\(program) \(args.joined(separator: " "))"
        case .manualGuidance(let instructions): instructions
        }
    }
}

struct FindingWarning: Codable, Sendable, Hashable {
    let code: String
    let message: String
    let blocksAuto: Bool

    enum CodingKeys: String, CodingKey {
        case code, message
        case blocksAuto = "blocks_auto"
    }
}

struct Finding: Codable, Identifiable, Sendable {
    let id: String
    let ruleId: String
    let category: String
    let title: String
    let path: String?
    let allocatedBytes: UInt64
    let fileCount: UInt64
    let tier: SafetyTier
    let action: ActionKind
    let reason: String
    let regenerationNote: String
    let warnings: [FindingWarning]

    enum CodingKeys: String, CodingKey {
        case id, category, title, path, tier, action, reason, warnings
        case ruleId = "rule_id"
        case allocatedBytes = "allocated_bytes"
        case fileCount = "file_count"
        case regenerationNote = "regeneration_note"
    }

    var isBlocked: Bool {
        warnings.contains(where: \.blocksAuto)
    }

    var isSelectable: Bool {
        !action.isManual
    }
}

struct ApfsVolumeInfo: Codable, Identifiable, Sendable {
    let device: String
    let name: String
    let roles: [String]
    let mountPoint: String?
    let capacityConsumedBytes: UInt64
    let fileVault: Bool
    let sealed: Bool

    var id: String { device }

    enum CodingKeys: String, CodingKey {
        case device, name, roles, sealed
        case mountPoint = "mount_point"
        case capacityConsumedBytes = "capacity_consumed_bytes"
        case fileVault = "file_vault"
    }
}

struct ApfsSummary: Codable, Sendable {
    let containerRef: String
    let sizeBytes: UInt64
    let inUseBytes: UInt64
    let freeBytes: UInt64
    let volumes: [ApfsVolumeInfo]
    let mountedRuntimeVolumes: [ApfsVolumeInfo]
    let dataVolumeUsedBytes: UInt64
    let dataVolumeAvailBytes: UInt64
    let dataInodesUsed: UInt64?
    let dataInodesFree: UInt64?
    let localSnapshots: [String]

    enum CodingKeys: String, CodingKey {
        case volumes
        case containerRef = "container_ref"
        case sizeBytes = "size_bytes"
        case inUseBytes = "in_use_bytes"
        case freeBytes = "free_bytes"
        case mountedRuntimeVolumes = "mounted_runtime_volumes"
        case dataVolumeUsedBytes = "data_volume_used_bytes"
        case dataVolumeAvailBytes = "data_volume_avail_bytes"
        case dataInodesUsed = "data_inodes_used"
        case dataInodesFree = "data_inodes_free"
        case localSnapshots = "local_snapshots"
    }

    var usedFraction: Double {
        guard sizeBytes > 0 else { return 0 }
        return min(1.0, max(0.0, Double(inUseBytes) / Double(sizeBytes)))
    }
}

struct DirEntrySummary: Codable, Identifiable, Sendable {
    let path: String
    let allocatedBytes: UInt64
    let fileCount: UInt64
    let permissionErrors: Int

    var id: String { path }

    var displayName: String {
        URL(fileURLWithPath: path).lastPathComponent
    }

    enum CodingKeys: String, CodingKey {
        case path
        case allocatedBytes = "allocated_bytes"
        case fileCount = "file_count"
        case permissionErrors = "permission_errors"
    }
}

struct PermissionIssue: Codable, Identifiable, Sendable {
    let path: String
    let kind: String
    let remediation: String

    var id: String { path }
}

struct ScanReport: Codable, Sendable {
    let timestamp: String
    let apfs: ApfsSummary
    let topDataEntries: [DirEntrySummary]
    let topHomeEntries: [DirEntrySummary]
    let scannedDataBytes: UInt64
    let unaccountedDataBytes: Int64
    let permissionIssues: [PermissionIssue]
    let scanDurationMs: UInt64

    enum CodingKeys: String, CodingKey {
        case timestamp, apfs
        case topDataEntries = "top_data_entries"
        case topHomeEntries = "top_home_entries"
        case scannedDataBytes = "scanned_data_bytes"
        case unaccountedDataBytes = "unaccounted_data_bytes"
        case permissionIssues = "permission_issues"
        case scanDurationMs = "scan_duration_ms"
    }
}

struct AuditReport: Codable, Sendable {
    let timestamp: String
    let apfs: ApfsSummary
    let findings: [Finding]
    let reclaimableQuickWinBytes: UInt64
    let reclaimableRegenerableBytes: UInt64
    let reviewBytes: UInt64
    let permissionIssues: [PermissionIssue]

    enum CodingKeys: String, CodingKey {
        case timestamp, apfs, findings
        case reclaimableQuickWinBytes = "reclaimable_quick_win_bytes"
        case reclaimableRegenerableBytes = "reclaimable_regenerable_bytes"
        case reviewBytes = "review_bytes"
        case permissionIssues = "permission_issues"
    }
}

struct ActionResult: Codable, Identifiable, Sendable {
    let timestamp: String
    let findingId: String
    let ruleId: String
    let title: String
    let path: String?
    let action: String
    let status: String
    let estimatedBytes: UInt64
    let detail: String

    var id: String { "\(timestamp)-\(findingId)" }

    enum CodingKeys: String, CodingKey {
        case timestamp, title, path, action, status, detail
        case findingId = "finding_id"
        case ruleId = "rule_id"
        case estimatedBytes = "estimated_bytes"
    }
}

enum ByteFormat {
    static func si(_ bytes: UInt64) -> String {
        let formatter = ByteCountFormatter()
        formatter.countStyle = .decimal
        formatter.allowedUnits = [.useBytes, .useKB, .useMB, .useGB, .useTB]
        return formatter.string(fromByteCount: Int64(min(bytes, UInt64(Int64.max))))
    }

    static func siSigned(_ bytes: Int64) -> String {
        if bytes == 0 { return "0 B" }
        let prefix = bytes > 0 ? "+" : "-"
        return prefix + si(bytes.magnitude)
    }
}
