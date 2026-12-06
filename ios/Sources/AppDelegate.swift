import SwiftUI
import UIKit
import UserNotifications

extension Notification.Name {
    /// Posted when a BLE notification is tapped; object is the approval URL.
    static let frossKeyOpen = Notification.Name("net.frosskey.open")
}

final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        return true
    }

    /// Show the banner even while the app is open, so a pushed request is not missed.
    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        [.banner, .sound]
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse
    ) async {
        let info = response.notification.request.content.userInfo
        guard let urlString = info["url"] as? String,
              let url = URL(string: urlString)
        else { return }

        switch response.actionIdentifier {
        case BLEManager.denyAction:
            // Denying needs no signature, so it is done here in the background and
            // the app never has to come to the foreground.
            guard let deny = URL(string: urlString + "/deny") else { return }
            var request = URLRequest(url: deny)
            request.httpMethod = "POST"
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = Data("{}".utf8)
            _ = try? await URLSession.shared.data(for: request)

        case BLEManager.approveAction, UNNotificationDefaultActionIdentifier:
            // Approving needs Face ID + the Secure Enclave, so hand off to the app.
            await MainActor.run {
                NotificationCenter.default.post(name: .frossKeyOpen, object: url)
            }

        default:
            break
        }
    }
}
