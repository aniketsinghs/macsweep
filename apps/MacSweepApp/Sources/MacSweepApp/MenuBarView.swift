import AppKit
import SwiftUI

struct MenuBarView: View {
    @Bindable var store: AppStore
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("MacSweep", systemImage: "internaldrive.fill")
                    .font(.headline)
                Spacer()
                if store.isScanning {
                    ProgressView()
                        .controlSize(.small)
                }
            }

            if let apfs = store.apfs {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("\(ByteFormat.si(apfs.freeBytes)) free")
                            .font(.title3.weight(.bold).monospacedDigit())
                        Spacer()
                        Text("\(Int(apfs.usedFraction * 100))% used")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    ProgressView(value: apfs.usedFraction)
                        .tint(apfs.usedFraction > 0.85 ? .red : apfs.usedFraction > 0.7 ? .orange : .accentColor)
                }

                Divider()

                HStack {
                    VStack(alignment: .leading) {
                        Text("Quick Wins")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(ByteFormat.si(store.auditReport?.reclaimableQuickWinBytes ?? 0))
                            .font(.callout.weight(.semibold).monospacedDigit())
                            .foregroundStyle(.green)
                    }
                    Spacer()
                    VStack(alignment: .trailing) {
                        Text("Regenerable")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(ByteFormat.si(store.auditReport?.reclaimableRegenerableBytes ?? 0))
                            .font(.callout.weight(.semibold).monospacedDigit())
                            .foregroundStyle(.cyan)
                    }
                }
                if let lastDate = store.lastScanDate {
                    Text("Updated \(lastDate, style: .relative) ago")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            } else {
                Text("Click Scan Now to inspect your Mac's storage.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Divider()

            HStack {
                Button("Scan Now") {
                    store.refreshAll()
                }
                .disabled(store.isScanning || store.isCleaning)

                Button("Open Dashboard") {
                    openWindow(id: "dashboard")
                    WindowManager.shared.showDashboard()
                }
                .buttonStyle(.borderedProminent)
            }

            Button("Quit MacSweep") {
                NSApplication.shared.terminate(nil)
            }
            .buttonStyle(.plain)
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        .padding(14)
        .frame(width: 280)
        .onAppear {
            WindowManager.shared.openDashboardAction = {
                openWindow(id: "dashboard")
            }
        }
    }
}
