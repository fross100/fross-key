import SwiftUI

struct ContentView: View {
    /// Set by the app when a `frosskey://` URL opens.
    static var lastURL: URL?

    @State private var pending: URL?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("FrossKey")
                .font(.largeTitle.weight(.semibold))

            Text("M0 scaffold — hello world. Approval flow lands in M3.")
                .font(.callout)
                .foregroundStyle(.secondary)

            Divider()

            LabeledContent("Daemon", value: "not connected")
            LabeledContent("Device key", value: "not enrolled")
            LabeledContent("Pending", value: pending?.absoluteString ?? "—")

            Spacer()
        }
        .padding(24)
        .task {
            pending = Self.lastURL
        }
    }
}

#Preview {
    ContentView()
}
