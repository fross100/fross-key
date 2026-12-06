import Foundation
import Observation
import UIKit
import UserNotifications

@Observable
@MainActor
final class AppModel {
    var publicKeyHex = ""
    var target: ApprovalTarget?
    var details: RequestDetails?
    var message = ""
    var errorMessage: String?
    var pastedURL = ""
    var busy = false
    var watching = false
    var bleStatus = "bluetooth idle"

    private let ble = BLEManager()
    private var watchTask: Task<Void, Never>?
    private let watchBaseKey = "frosskey.watchBase"
    var daemonAddress: String =
        UserDefaults.standard.string(forKey: "frosskey.watchBase") ?? ""

    init() {
        loadDeviceKey()
    }

    /// Daemon address learned from the first approval link, so the app can poll
    /// for requests without one.
    var watchBase: URL? {
        get {
            UserDefaults.standard.string(forKey: watchBaseKey).flatMap(URL.init(string:))
        }
        set {
            UserDefaults.standard.set(newValue?.absoluteString, forKey: watchBaseKey)
        }
    }

    func saveDaemonAddress() {
        let trimmed = daemonAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed),
              url.scheme == "https" || url.scheme == "http",
              url.host != nil
        else {
            errorMessage = "Enter a URL like https://fromarchy.tailf2a03a.ts.net"
            return
        }
        watchBase = url
        daemonAddress = url.absoluteString
        errorMessage = nil
        message = "Daemon address saved"
    }

    /// Start the BLE link and ask for notification permission. Safe to call twice.
    func startBLE() {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        NotificationCenter.default.addObserver(
            forName: .frossKeyOpen,
            object: nil,
            queue: .main
        ) { [weak self] note in
            guard let url = note.object as? URL else { return }
            Task { @MainActor in self?.open(url) }
        }
        // A pushed request also starts the watch loop's job: show it if we are open.
        ble.onStatus = { [weak self] text in
            Task { @MainActor in self?.bleStatus = text }
        }
        ble.onRequest = { [weak self] request in
            Task { @MainActor in
                guard let self else { return }
                if self.details == nil, let url = URL(string: request.url) {
                    self.open(url)
                }
            }
        }
        ble.start()
    }

    func toggleWatching() {
        watching ? stopWatching() : startWatching()
    }

    func startWatching() {
        guard let base = watchBase else {
            errorMessage = "Open one approval link first, so FrossKey learns your daemon address."
            return
        }
        guard watchTask == nil else { return }
        errorMessage = nil
        watching = true
        UIApplication.shared.isIdleTimerDisabled = true

        watchTask = Task { @MainActor in
            while watching && !Task.isCancelled {
                if let item = try? await DaemonClient.pending(at: base).first,
                   let url = URL(string: base.absoluteString + "/r/" + item.code) {
                    open(url)
                    break
                }
                try? await Task.sleep(nanoseconds: 1_500_000_000)
            }
        }
    }

    func stopWatching() {
        watching = false
        watchTask?.cancel()
        watchTask = nil
        UIApplication.shared.isIdleTimerDisabled = false
    }

    func loadDeviceKey() {
        do {
            let key = try DeviceKey.loadOrCreate()
            publicKeyHex = DeviceKey.publicKeyHex(key)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func open(_ url: URL) {
        // frosskey://approve?url=<percent-encoded https url> — hand off to the
        // https form so both entry points share one parser.
        if url.scheme == "frosskey" {
            let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
            if let inner = components?.queryItems?.first(where: { $0.name == "url" })?.value,
               let nested = URL(string: inner) {
                open(nested)
            } else {
                errorMessage = "That FrossKey link carries no approval URL."
            }
            return
        }

        guard let target = ApprovalTarget(url: url) else {
            errorMessage = "That link is not a FrossKey approval URL."
            return
        }
        watchBase = target.baseURL
        daemonAddress = target.baseURL.absoluteString
        self.target = target
        details = nil
        message = ""
        errorMessage = nil
        Task { await load() }
    }

    func openPasted() {
        let trimmed = pastedURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed) else {
            errorMessage = "Not a URL."
            return
        }
        open(url)
    }

    func load() async {
        guard let target else { return }
        busy = true
        defer { busy = false }
        do {
            details = try await DaemonClient(target: target).details()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func approve() async {
        guard let target, let details else { return }
        busy = true
        defer { busy = false }
        do {
            let key = try DeviceKey.loadOrCreate()
            let signature = try DeviceKey.sign(key, message: details.signingBytes)
            let device = try await DaemonClient(target: target).approve(signature: signature)
            message = "Approved as \(device)"
            self.details = nil
            if watching { restartWatching() }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func deny() async {
        guard let target else { return }
        busy = true
        defer { busy = false }
        do {
            _ = try await DaemonClient(target: target).deny()
            message = "Denied"
            details = nil
            if watching { restartWatching() }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func restartWatching() {
        watchTask?.cancel()
        watchTask = nil
        startWatching()
    }

    func reset() {
        target = nil
        details = nil
        message = ""
        errorMessage = nil
    }
}
