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
