import SwiftUI

@main
struct FrossKeyApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
                .onOpenURL { url in
                    // M3: frosskey://<host>/<token> -> fetch details, approve with Face ID.
                    ContentView.lastURL = url
                }
        }
    }
}
