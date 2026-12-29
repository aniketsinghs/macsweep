import AppKit
import SwiftUI

struct DashboardView: View {
    @Bindable var store: AppStore
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        NavigationSplitView {
            List(SidebarSection.allCases, selection: $store.section) { item in
                NavigationLink(value: item) {
                    Label {
                        HStack {
                            Text(item.rawValue)
                            Spacer()
                            if item == .audit, let count = store.auditReport?.findings.count, count > 0 {
                                Text("\(count)")
                                    .font(.caption2.weight(.semibold))
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Color.secondary.opacity(0.18), in: Capsule())
                            } else if item == .permissions {
                                let warnCount = (store.scanReport?.permissionIssues.count ?? 0) + store.appManagementBlockers.count
                                if warnCount > 0 {
                                    Text("\(warnCount)")
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(.white)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(Color.orange, in: Capsule())
                                }
                            }
                        }
                    } icon: {
                        Image(systemName: item.symbol)
                    }
                }
            }
            .listStyle(.sidebar)
            .navigationSplitViewColumnWidth(min: 190, ideal: 215, max: 260)
            .safeAreaInset(edge: .bottom) {
                if let apfs = store.apfs {
                    VStack(alignment: .leading, spacing: 6) {
                        ProgressView(value: apfs.usedFraction)
                            .tint(apfs.usedFraction > 0.85 ? .red : apfs.usedFraction > 0.7 ? .orange : .accentColor)
                        Text("\(ByteFormat.si(apfs.freeBytes)) free of \(ByteFormat.si(apfs.sizeBytes))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(14)
                }
            }
        } detail: {
            Group {
                switch store.section {
                case .overview:
                    OverviewView(store: store)
                case .audit:
                    AuditView(store: store)
                case .permissions:
                    PermissionsView(store: store)
                }
            }
            .toolbarBackground(.hidden, for: .windowToolbar)
            .background(TitlebarConfigurator())
            .onAppear {
                WindowManager.shared.openDashboardAction = {
                    openWindow(id: "dashboard")
                }
            }
            .alert("Something went wrong", isPresented: Binding(
                get: { store.errorMessage != nil },
                set: { if !$0 { store.errorMessage = nil } }
            )) {
                Button("OK") { store.errorMessage = nil }
            } message: {
                Text(store.errorMessage ?? "")
            }
        }
        .navigationSplitViewStyle(.balanced)
    }
}

private struct TitlebarConfigurator: NSViewRepresentable {
    func makeNSView(context: Context) -> WindowObserverView {
        WindowObserverView()
    }

    func updateNSView(_ nsView: WindowObserverView, context: Context) {}
}

private final class WindowObserverView: NSView {
    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        guard let window else { return }
        MainActor.assumeIsolated {
            WindowManager.shared.register(window: window)
        }
    }
}
