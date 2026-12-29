import AppKit
import SwiftUI

@MainActor
final class WindowManager {
    static let shared = WindowManager()
    weak var dashboardWindow: NSWindow?
    var openDashboardAction: (() -> Void)?
    var isCleaningProvider: () -> Bool = { false }
    private var doubleClickMonitor: Any?

    func register(window: NSWindow) {
        dashboardWindow = window
        window.isReleasedWhenClosed = false
        window.isMovableByWindowBackground = false
        window.titlebarSeparatorStyle = .none
        window.titleVisibility = .hidden
        window.setFrameAutosaveName("MacSweepDashboard")
        installTitlebarDoubleClickMonitor()
    }

    private func installTitlebarDoubleClickMonitor() {
        guard doubleClickMonitor == nil else { return }
        doubleClickMonitor = NSEvent.addLocalMonitorForEvents(matching: .leftMouseDown) { [weak self] event in
            guard event.clickCount == 2, let self else { return event }
            guard let window = self.dashboardWindow,
                  event.window === window,
                  window.styleMask.contains(.resizable) else {
                return event
            }

            // Respect System Settings -> Desktop & Dock -> Double-click title bar action
            let pref = UserDefaults.standard.string(forKey: "AppleActionOnDoubleClick") ?? "Maximize"
            if pref == "None" {
                return event
            }

            // Ignore clicks near traffic-light window controls
            let loc = event.locationInWindow
            if loc.x < 88 {
                return event
            }

            // Compute topbar (titlebar + unified toolbar) vertical threshold
            let barHeight = max(38, window.frame.height - window.contentLayoutRect.height)
            let barMinY = window.frame.height - barHeight
            guard loc.y >= barMinY && loc.y <= window.frame.height else {
                return event
            }

            // Skip interactive controls inside the toolbar (sidebar toggle, refresh, text fields)
            if let hit = window.contentView?.superview?.hitTest(loc) {
                if hit is NSControl || hit.superview is NSControl {
                    return event
                }
                let cls = NSStringFromClass(type(of: hit))
                if cls.contains("Button") || cls.contains("ItemViewer") {
                    return event
                }
            }

            if pref == "Minimize" {
                window.performMiniaturize(nil)
            } else {
                window.performZoom(nil)
            }
            return nil
        }
    }

    func showDashboard() {
        if let win = dashboardWindow {
            if win.isMiniaturized {
                win.deminiaturize(nil)
            }
            if !win.isVisible {
                openDashboardAction?()
            }
            win.makeKeyAndOrderFront(nil)
        } else if let fallback = NSApp.windows.first(where: { $0.identifier?.rawValue == "dashboard" || $0.title == "MacSweep" }) {
            if fallback.isMiniaturized {
                fallback.deminiaturize(nil)
            }
            fallback.makeKeyAndOrderFront(nil)
        } else {
            openDashboardAction?()
        }
        NSApp.activate(ignoringOtherApps: true)
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        // Keep the MenuBarExtra running after closing the dashboard window.
        false
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        MainActor.assumeIsolated {
            WindowManager.shared.showDashboard()
        }
        return true
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        let cleaning = MainActor.assumeIsolated {
            WindowManager.shared.isCleaningProvider()
        }
        guard cleaning else { return .terminateNow }

        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "Cleanup is currently in progress"
        alert.informativeText = "Quitting now may interrupt an active cleanup operation."
        alert.addButton(withTitle: "Keep Running")
        alert.addButton(withTitle: "Quit Anyway")
        return alert.runModal() == .alertSecondButtonReturn ? .terminateNow : .terminateCancel
    }
}

@main
struct MacSweepApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var store = AppStore()

    var body: some Scene {
        Window("MacSweep", id: "dashboard") {
            DashboardView(store: store)
                .frame(minWidth: 960, minHeight: 620)
                .onAppear {
                    WindowManager.shared.isCleaningProvider = { [store] in
                        store.isCleaning
                    }
                    if store.scanReport == nil && !store.isScanning {
                        store.refreshAll()
                    }
                }
        }
        .windowToolbarStyle(.unifiedCompact(showsTitle: false))
        .defaultSize(width: 1120, height: 700)
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("Open MacSweep Dashboard") {
                    WindowManager.shared.showDashboard()
                }
                .keyboardShortcut("0", modifiers: .command)
            }
            CommandGroup(after: .toolbar) {
                Button("Scan Now") {
                    store.refreshAll()
                }
                .keyboardShortcut("r", modifiers: .command)
                .disabled(store.isScanning || store.isCleaning)

                Divider()

                Button("Overview") {
                    store.section = .overview
                    WindowManager.shared.showDashboard()
                }
                .keyboardShortcut("1", modifiers: .command)

                Button("Audit & Clean") {
                    store.section = .audit
                    WindowManager.shared.showDashboard()
                }
                .keyboardShortcut("2", modifiers: .command)

                Button("Permissions") {
                    store.section = .permissions
                    WindowManager.shared.showDashboard()
                }
                .keyboardShortcut("3", modifiers: .command)
            }
        }

        MenuBarExtra {
            MenuBarView(store: store)
        } label: {
            if let free = store.apfs?.freeBytes {
                Label(ByteFormat.si(free), systemImage: "internaldrive")
            } else {
                Label("MacSweep", systemImage: "internaldrive")
            }
        }
        .menuBarExtraStyle(.window)
    }
}
