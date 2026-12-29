import SwiftUI

struct OverviewView: View {
    @Bindable var store: AppStore

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                HStack(alignment: .center) {
                    Text("Storage Overview")
                        .font(.largeTitle.weight(.bold))
                    Spacer()
                    if store.isScanning || store.isCleaning {
                        HStack(spacing: 6) {
                            ProgressView()
                                .controlSize(.small)
                            Text(store.isCleaning ? "Cleaning..." : "Scanning...")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    Button {
                        store.refreshAll()
                    } label: {
                        Label("Scan Now", systemImage: "arrow.clockwise")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.regular)
                    .disabled(store.isScanning || store.isCleaning)
                    .help("Rescan APFS volumes and folders (⌘R)")
                }

                if let apfs = store.apfs {
                    apfsHeroCard(apfs)
                } else if store.isScanning {
                    ContentUnavailableView("Scanning APFS Volumes...", systemImage: "internaldrive")
                        .frame(maxWidth: .infinity, minHeight: 220)
                }

                // Savings summary cards
                HStack(spacing: 14) {
                    StatCard(
                        title: "Quick Wins",
                        value: ByteFormat.si(store.auditReport?.reclaimableQuickWinBytes ?? 0),
                        subtitle: "Obsolete & stale leftovers",
                        color: .green,
                        symbol: "bolt.fill"
                    ) {
                        store.tierFilter = .quickWin
                        store.section = .audit
                    }
                    StatCard(
                        title: "Regenerable",
                        value: ByteFormat.si(store.auditReport?.reclaimableRegenerableBytes ?? 0),
                        subtitle: "Caches & build outputs",
                        color: .cyan,
                        symbol: "arrow.triangle.2.circlepath"
                    ) {
                        store.tierFilter = .regenerable
                        store.section = .audit
                    }
                    StatCard(
                        title: "Review",
                        value: ByteFormat.si(store.auditReport?.reviewBytes ?? 0),
                        subtitle: "SDKs, emulators & media",
                        color: .orange,
                        symbol: "eye.fill"
                    ) {
                        store.tierFilter = .review
                        store.section = .audit
                    }
                }

                if let scan = store.scanReport {
                    dataVolumeAccountingCard(scan)
                    topFoldersCard(title: "Top Home Folders", entries: scan.topHomeEntries)
                    topFoldersCard(title: "Top /System/Volumes/Data Entries", entries: scan.topDataEntries)
                }
            }
            .padding(.horizontal, 24)
            .padding(.top, 2)
            .padding(.bottom, 24)
        }
    }

    @ViewBuilder
    private func apfsHeroCard(_ apfs: ApfsSummary) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("APFS Container \(apfs.containerRef)")
                        .font(.headline)
                    Text("\(ByteFormat.si(apfs.inUseBytes)) used of \(ByteFormat.si(apfs.sizeBytes))")
                        .font(.title2.weight(.semibold))
                }
                Spacer()
                Text("\(ByteFormat.si(apfs.freeBytes)) available")
                    .font(.title3.weight(.medium))
                    .foregroundStyle(.secondary)
            }

            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    RoundedRectangle(cornerRadius: 8)
                        .fill(Color.secondary.opacity(0.16))
                    RoundedRectangle(cornerRadius: 8)
                        .fill(LinearGradient(
                            colors: [.blue, .cyan],
                            startPoint: .leading,
                            endPoint: .trailing
                        ))
                        .frame(width: max(8, geo.size.width * apfs.usedFraction))
                }
            }
            .frame(height: 18)

            HStack(spacing: 18) {
                if let used = apfs.dataInodesUsed {
                    Label("\(used.formatted()) files/inodes", systemImage: "doc.on.doc")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Label(
                    apfs.localSnapshots.isEmpty ? "No local Time Machine snapshots" : "\(apfs.localSnapshots.count) snapshot(s)",
                    systemImage: "clock.arrow.circlepath"
                )
                .font(.caption)
                .foregroundStyle(.secondary)

                if let scan = store.scanReport {
                    Label(String(format: "Scanned in %.2fs", Double(scan.scanDurationMs) / 1000.0), systemImage: "speedometer")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                if let lastDate = store.lastScanDate {
                    Text("• Updated \(lastDate, style: .relative) ago")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .padding(18)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14))
    }

    @ViewBuilder
    private func dataVolumeAccountingCard(_ scan: ScanReport) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Data Volume Accounting (df vs. du)")
                .font(.headline)
            HStack(spacing: 24) {
                MetricPill(label: "Data Used", value: ByteFormat.si(scan.apfs.dataVolumeUsedBytes))
                MetricPill(label: "Readable Scanned", value: ByteFormat.si(scan.scannedDataBytes))
                MetricPill(label: "Unaccounted (TCC / purgeable)", value: ByteFormat.siSigned(scan.unaccountedDataBytes))
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
    }

    @ViewBuilder
    private func topFoldersCard(title: String, entries: [DirEntrySummary]) -> some View {
        let visible = entries.filter { $0.allocatedBytes > 0 }.prefix(10)
        let maxBytes = max(1, visible.first?.allocatedBytes ?? 1)

        VStack(alignment: .leading, spacing: 10) {
            Text(title)
                .font(.headline)

            ForEach(Array(visible)) { entry in
                HStack(spacing: 12) {
                    Text(entry.displayName)
                        .font(.callout.weight(.medium))
                        .frame(width: 170, alignment: .leading)
                        .lineLimit(1)

                    GeometryReader { geo in
                        ZStack(alignment: .leading) {
                            Capsule().fill(Color.secondary.opacity(0.14))
                            Capsule()
                                .fill(Color.accentColor.opacity(0.8))
                                .frame(width: max(4, geo.size.width * (Double(entry.allocatedBytes) / Double(maxBytes))))
                        }
                    }
                    .frame(height: 8)

                    Text(ByteFormat.si(entry.allocatedBytes))
                        .font(.callout.monospacedDigit())
                        .frame(width: 82, alignment: .trailing)

                    Button {
                        store.revealInFinder(entry.path)
                    } label: {
                        Image(systemName: "folder")
                    }
                    .buttonStyle(.borderless)
                    .help("Reveal \(entry.path) in Finder")
                }
                .contextMenu {
                    Button("Reveal in Finder") {
                        store.revealInFinder(entry.path)
                    }
                    Button("Copy Path") {
                        store.copyPath(entry.path)
                    }
                }
            }
        }
        .padding(16)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
    }
}

private struct StatCard: View {
    let title: String
    let value: String
    let subtitle: String
    let color: Color
    let symbol: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Image(systemName: symbol)
                        .foregroundStyle(color)
                    Text(title)
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                Text(value)
                    .font(.title2.weight(.bold).monospacedDigit())
                    .foregroundStyle(.primary)
                Text(subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
        }
        .buttonStyle(.plain)
    }
}

private struct MetricPill: View {
    let label: String
    let value: String

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.callout.weight(.semibold).monospacedDigit())
        }
    }
}
