import SwiftUI

struct PermissionsView: View {
    @Bindable var store: AppStore

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                HStack(alignment: .center) {
                    Text("Permissions & Diagnostics")
                        .font(.largeTitle.weight(.bold))
                    Spacer()
                    Button {
                        store.refreshAll()
                    } label: {
                        Label("Re-check", systemImage: "arrow.clockwise")
                    }
                    .buttonStyle(.bordered)
                    .disabled(store.isScanning || store.isCleaning)
                }

                Text("MacSweep skips Photos, Music, Movies, Mail, Messages, Safari, Desktop, Documents, and Downloads by default so macOS doesn’t prompt you with permission dialogs on launch. Grant Full Disk Access only if you want deeper visibility.")
                    .foregroundStyle(.secondary)

                HStack(spacing: 12) {
                    Button {
                        store.openFullDiskAccessSettings()
                    } label: {
                        Label("Open Full Disk Access Settings", systemImage: "lock.open")
                    }
                    .buttonStyle(.borderedProminent)

                    Button {
                        store.openAppManagementSettings()
                    } label: {
                        Label("Open App Management Settings", systemImage: "app.badge.checkmark")
                    }
                    .buttonStyle(.bordered)
                }

                VStack(alignment: .leading, spacing: 10) {
                    Text("Unreadable TCC Folders")
                        .font(.headline)
                    let issues = store.scanReport?.permissionIssues ?? []
                    if issues.isEmpty {
                        Label("No TCC blocks detected on standard folders.", systemImage: "checkmark.seal.fill")
                            .foregroundStyle(.green)
                    } else {
                        ForEach(issues) { issue in
                            HStack(alignment: .top, spacing: 10) {
                                Image(systemName: "lock.fill")
                                    .foregroundStyle(.orange)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(issue.path)
                                        .font(.callout.monospaced())
                                    Text("\(issue.kind) — \(issue.remediation)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 10))
                        }
                    }
                }

                VStack(alignment: .leading, spacing: 10) {
                    Text("Nested .app Blockers (com.apple.macl)")
                        .font(.headline)
                    let blockers = store.appManagementBlockers
                    if blockers.isEmpty {
                        Label("No nested App Management blockers found.", systemImage: "checkmark.seal.fill")
                            .foregroundStyle(.green)
                    } else {
                        ForEach(blockers) { item in
                            HStack(alignment: .top, spacing: 10) {
                                Image(systemName: "hand.raised.fill")
                                    .foregroundStyle(.red)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(item.title)
                                        .font(.callout.weight(.medium))
                                    if let p = item.path {
                                        Text(p)
                                            .font(.caption.monospaced())
                                            .foregroundStyle(.secondary)
                                    }
                                    Text("Reveal in Finder to drag to Trash, or enable App Management.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                if let p = item.path {
                                    Button("Reveal") {
                                        store.revealInFinder(p)
                                    }
                                    .controlSize(.small)
                                }
                            }
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 10))
                        }
                    }
                }
            }
            .padding(.horizontal, 24)
            .padding(.top, 2)
            .padding(.bottom, 24)
        }
    }
}
