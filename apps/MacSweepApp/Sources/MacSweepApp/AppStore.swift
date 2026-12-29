import AppKit
import Foundation
import Observation

enum SidebarSection: String, CaseIterable, Identifiable {
    case overview = "Overview"
    case audit = "Audit & Clean"
    case permissions = "Permissions"

    var id: String { rawValue }

    var symbol: String {
        switch self {
        case .overview: "internaldrive"
        case .audit: "sparkles"
        case .permissions: "lock.shield"
        }
    }
}

@MainActor
@Observable
final class AppStore {
    var section: SidebarSection = .overview
    var scanReport: ScanReport?
    var auditReport: AuditReport?
    var isScanning = false
    var isCleaning = false
    var errorMessage: String?

    var tierFilter: SafetyTier? = nil
    var searchText = ""
    var selectedIds: Set<String> = []
    var focusedFindingId: String?
    var useTrash = true

    var showConfirmClean = false
    var lastCleanResults: [ActionResult]?
    var showCleanSummary = false

    var lastScanDate: Date?

    var apfs: ApfsSummary? {
        auditReport?.apfs ?? scanReport?.apfs
    }

    var filteredFindings: [Finding] {
        guard let findings = auditReport?.findings else { return [] }
        return findings.filter { item in
            if let tierFilter, item.tier != tierFilter {
                return false
            }
            if !searchText.isEmpty {
                let q = searchText.lowercased()
                let matchesTitle = item.title.lowercased().contains(q)
                let matchesRule = item.ruleId.lowercased().contains(q)
                let matchesPath = item.path?.lowercased().contains(q) ?? false
                return matchesTitle || matchesRule || matchesPath
            }
            return true
        }
    }

    var focusedFinding: Finding? {
        if let id = focusedFindingId {
            return auditReport?.findings.first(where: { $0.id == id })
        }
        return filteredFindings.first
    }

    var selectedFindings: [Finding] {
        guard let findings = auditReport?.findings else { return [] }
        return findings.filter { selectedIds.contains($0.id) }
    }

    var selectedBytes: UInt64 {
        selectedFindings.reduce(0) { $0 + $1.allocatedBytes }
    }

    var selectedBlockedCount: Int {
        selectedFindings.filter(\.isBlocked).count
    }

    var appManagementBlockers: [Finding] {
        (auditReport?.findings ?? []).filter { f in
            f.warnings.contains(where: { $0.code == "app_management" })
        }
    }

    func refreshAll() {
        guard !isScanning && !isCleaning else { return }
        isScanning = true
        errorMessage = nil

        Task.detached(priority: .userInitiated) {
            do {
                async let scanTask = MacSweepCLI.scan()
                async let auditTask = MacSweepCLI.audit()
                let (scan, audit) = try await (scanTask, auditTask)
                await MainActor.run {
                    self.scanReport = scan
                    self.auditReport = audit
                    let validIds = Set(audit.findings.map(\.id))
                    self.selectedIds.formIntersection(validIds)
                    if self.focusedFindingId == nil {
                        self.focusedFindingId = audit.findings.first?.id
                    }
                    self.lastScanDate = Date()
                    self.isScanning = false
                }
            } catch {
                await MainActor.run {
                    self.errorMessage = error.localizedDescription
                    self.isScanning = false
                }
            }
        }
    }

    func toggleSelection(_ finding: Finding) {
        guard finding.isSelectable else { return }
        if selectedIds.contains(finding.id) {
            selectedIds.remove(finding.id)
        } else {
            selectedIds.insert(finding.id)
        }
    }

    func selectSafe() {
        guard let findings = auditReport?.findings else { return }
        for f in findings where (f.tier == .quickWin || f.tier == .regenerable) && f.isSelectable && !f.isBlocked {
            selectedIds.insert(f.id)
        }
    }

    func selectQuickWins() {
        guard let findings = auditReport?.findings else { return }
        selectedIds.removeAll()
        for f in findings where f.tier == .quickWin && f.isSelectable && !f.isBlocked {
            selectedIds.insert(f.id)
        }
    }

    func clearSelection() {
        selectedIds.removeAll()
    }

    func executeClean() {
        let ids = Array(selectedIds)
        guard !ids.isEmpty, !isCleaning else { return }
        isCleaning = true
        showConfirmClean = false
        let trashFlag = useTrash

        Task.detached(priority: .userInitiated) {
            do {
                let results = try MacSweepCLI.clean(ids: ids, useTrash: trashFlag)
                let scan = try MacSweepCLI.scan()
                let audit = try MacSweepCLI.audit()
                await MainActor.run {
                    self.lastCleanResults = results
                    self.showCleanSummary = true
                    self.selectedIds.removeAll()
                    self.scanReport = scan
                    self.auditReport = audit
                    if let focused = self.focusedFindingId, !audit.findings.contains(where: { $0.id == focused }) {
                        self.focusedFindingId = audit.findings.first?.id
                    }
                    self.lastScanDate = Date()
                    self.isCleaning = false
                }
            } catch {
                await MainActor.run {
                    self.errorMessage = error.localizedDescription
                    self.isCleaning = false
                }
            }
        }
    }

    func revealInFinder(_ path: String) {
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
    }

    func copyPath(_ path: String) {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(path, forType: .string)
    }

    func openFullDiskAccessSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") {
            NSWorkspace.shared.open(url)
        }
    }

    func openAppManagementSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AppManagement") {
            NSWorkspace.shared.open(url)
        }
    }
}
