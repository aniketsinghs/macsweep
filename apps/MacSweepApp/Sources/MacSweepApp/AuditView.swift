import SwiftUI

struct AuditView: View {
    @Bindable var store: AppStore

    var body: some View {
        VStack(spacing: 0) {
            filterBar
            Divider()
            HSplitView {
                findingsList
                    .frame(minWidth: 420, idealWidth: 540)
                detailPane
                    .frame(minWidth: 280, idealWidth: 360)
            }
            Divider()
            actionBar
        }
        .alert("Confirm Cleanup", isPresented: $store.showConfirmClean) {
            Button("Cancel", role: .cancel) {}
            Button(store.useTrash ? "Move to Trash" : "Delete Permanently", role: store.useTrash ? nil : .destructive) {
                store.executeClean()
            }
        } message: {
            let count = store.selectedIds.count
            let size = ByteFormat.si(store.selectedBytes)
            let blocked = store.selectedBlockedCount
            let extra = blocked > 0 ? "\n\n\(blocked) item(s) have blocking warnings and will be skipped automatically." : ""
            Text("Clean \(count) selected item(s) (est. \(size))?\(extra)")
        }
        .sheet(isPresented: $store.showCleanSummary) {
            cleanSummarySheet
        }
    }

    private var filterBar: some View {
        HStack(spacing: 10) {
            filterPill(label: "All", tier: nil)
            ForEach(SafetyTier.allCases) { tier in
                filterPill(label: tier.label, tier: tier)
            }
            Spacer()
            HStack(spacing: 4) {
                TextField("Filter rules or paths...", text: $store.searchText)
                    .textFieldStyle(.roundedBorder)
                    .frame(maxWidth: 220)
                if !store.searchText.isEmpty {
                    Button {
                        store.searchText = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .help("Clear filter")
                }
            }
            Button {
                store.refreshAll()
            } label: {
                if store.isScanning {
                    ProgressView().controlSize(.small)
                } else {
                    Image(systemName: "arrow.clockwise")
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(store.isScanning || store.isCleaning)
            .help("Rescan rules (⌘R)")
        }
        .padding(.horizontal, 16)
        .padding(.top, 2)
        .padding(.bottom, 10)
    }

    private func filterPill(label: String, tier: SafetyTier?) -> some View {
        let active = store.tierFilter == tier
        return Button {
            store.tierFilter = tier
        } label: {
            Text(label)
                .font(.caption.weight(.medium))
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(active ? (tier?.color ?? Color.accentColor) : Color.secondary.opacity(0.14), in: Capsule())
                .foregroundStyle(active ? .white : .primary)
        }
        .buttonStyle(.plain)
    }

    private var findingsList: some View {
        Group {
            if store.filteredFindings.isEmpty {
                ContentUnavailableView.search(text: store.searchText)
            } else {
                List(store.filteredFindings, selection: $store.focusedFindingId) { item in
                    HStack(spacing: 10) {
                        Button {
                            store.toggleSelection(item)
                        } label: {
                            Image(systemName: store.selectedIds.contains(item.id) ? "checkmark.circle.fill" : "circle")
                                .foregroundStyle(
                                    !item.isSelectable ? Color.secondary.opacity(0.35) :
                                        store.selectedIds.contains(item.id) ? .accentColor : .secondary
                                )
                                .font(.title3)
                        }
                        .buttonStyle(.plain)
                        .disabled(!item.isSelectable)

                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(item.title)
                                    .font(.callout.weight(.medium))
                                    .lineLimit(1)
                                if item.isBlocked {
                                    Text("BLOCKED")
                                        .font(.caption2.weight(.bold))
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(Color.red.opacity(0.18), in: Capsule())
                                        .foregroundStyle(.red)
                                } else if !item.warnings.isEmpty {
                                    Text("WARN")
                                        .font(.caption2.weight(.bold))
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(Color.orange.opacity(0.18), in: Capsule())
                                        .foregroundStyle(.orange)
                                }
                            }
                            HStack(spacing: 6) {
                                Text(item.tier.label)
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(item.tier.color)
                                Text(item.ruleId)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }

                        Spacer()

                        Text(item.allocatedBytes > 0 ? ByteFormat.si(item.allocatedBytes) : "native")
                            .font(.callout.monospacedDigit().weight(.semibold))
                            .foregroundStyle(item.allocatedBytes > 0 ? .primary : .secondary)
                    }
                    .padding(.vertical, 3)
                    .tag(item.id)
                    .contextMenu {
                        if item.isSelectable {
                            Button(store.selectedIds.contains(item.id) ? "Deselect" : "Select for Cleanup") {
                                store.toggleSelection(item)
                            }
                        }
                        if let path = item.path {
                            Button("Reveal in Finder") {
                                store.revealInFinder(path)
                            }
                            Button("Copy Path") {
                                store.copyPath(path)
                            }
                        }
                    }
                }
            }
        }
    }

    private var detailPane: some View {
        ScrollView {
            if let f = store.focusedFinding {
                VStack(alignment: .leading, spacing: 14) {
                    HStack {
                        Text(f.tier.label.uppercased())
                            .font(.caption2.weight(.bold))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(f.tier.color.opacity(0.18), in: Capsule())
                            .foregroundStyle(f.tier.color)
                        Spacer()
                        if let path = f.path {
                            Button {
                                store.revealInFinder(path)
                            } label: {
                                Label("Finder", systemImage: "folder")
                            }
                            .controlSize(.small)
                        }
                    }

                    Text(f.title)
                        .font(.title3.weight(.bold))

                    Text(f.allocatedBytes > 0 ? "\(ByteFormat.si(f.allocatedBytes)) • \(f.fileCount.formatted()) files" : "Native tool command")
                        .font(.callout.monospacedDigit())
                        .foregroundStyle(.secondary)

                    if let path = f.path {
                        labeledBlock("Path", path, monospaced: true)
                    }
                    labeledBlock("Action", f.action.description(useTrash: store.useTrash))
                    labeledBlock("Why flagged", f.reason)
                    labeledBlock("After removal", f.regenerationNote)

                    if !f.warnings.isEmpty {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Warnings")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                            ForEach(f.warnings, id: \.self) { w in
                                HStack(alignment: .top, spacing: 8) {
                                    Image(systemName: w.blocksAuto ? "hand.raised.fill" : "exclamationmark.triangle.fill")
                                        .foregroundStyle(w.blocksAuto ? .red : .orange)
                                    Text(w.message)
                                        .font(.caption)
                                }
                                .padding(10)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background((w.blocksAuto ? Color.red : Color.orange).opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
                            }
                        }
                    }
                }
                .padding(18)
            } else {
                ContentUnavailableView("Select an item", systemImage: "sparkles")
            }
        }
    }

    private func labeledBlock(_ label: String, _ value: String, monospaced: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            Text(value)
                .font(monospaced ? .caption.monospaced() : .callout)
                .textSelection(.enabled)
        }
    }

    private var actionBar: some View {
        HStack(spacing: 12) {
            Button("Select Safe") { store.selectSafe() }
            Button("Quick Wins Only") { store.selectQuickWins() }
            Button("Clear") { store.clearSelection() }
                .disabled(store.selectedIds.isEmpty)

            Spacer()

            Toggle("Move to Trash", isOn: $store.useTrash)
                .toggleStyle(.switch)
                .controlSize(.small)

            Button {
                store.showConfirmClean = true
            } label: {
                Text(store.selectedIds.isEmpty
                     ? "Clean Selected"
                     : "Clean \(store.selectedIds.count) (\(ByteFormat.si(store.selectedBytes)))")
            }
            .buttonStyle(.borderedProminent)
            .disabled(store.selectedIds.isEmpty || store.isCleaning)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    private var cleanSummarySheet: some View {
        let results = store.lastCleanResults ?? []
        let okCount = results.filter { $0.status == "ok" }.count
        let freed = results.filter { $0.status == "ok" }.reduce(0) { $0 + $1.estimatedBytes }

        return VStack(alignment: .leading, spacing: 14) {
            Text("Cleanup Complete")
                .font(.title2.weight(.bold))
            Text("\(okCount) item(s) cleaned (~ \(ByteFormat.si(freed)))")
                .foregroundStyle(.secondary)

            List(results) { r in
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: r.status == "ok" ? "checkmark.circle.fill" : r.status == "skipped_blocked" ? "hand.raised.fill" : "exclamationmark.triangle.fill")
                        .foregroundStyle(r.status == "ok" ? .green : r.status == "skipped_blocked" ? .orange : .red)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(r.title).font(.callout.weight(.medium))
                        Text(r.detail).font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Text(ByteFormat.si(r.estimatedBytes))
                        .font(.caption.monospacedDigit())
                }
            }
            .frame(minHeight: 240)

            HStack {
                Spacer()
                Button("Done") { store.showCleanSummary = false }
                    .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 560, height: 420)
    }
}
