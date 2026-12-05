import Foundation
import Observation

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

    init() {
        loadDeviceKey()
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
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func reset() {
        target = nil
        details = nil
        message = ""
        errorMessage = nil
    }
}
