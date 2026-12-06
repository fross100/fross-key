import SwiftUI
import UIKit

struct ContentView: View {
    @Bindable var model: AppModel

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    if let details = model.details {
                        ApprovalCard(model: model, details: details)
                    } else {
                        StatusCard(model: model)
                        PasteCard(model: model)
                        DeviceCard(model: model)
                    }

                    if !model.message.isEmpty {
                        Label(model.message, systemImage: "checkmark.seal")
                            .foregroundStyle(.green)
                    }
                    if let error = model.errorMessage {
                        Label(error, systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.red)
                    }
                }
                .padding(20)
            }
            .navigationTitle("FrossKey")
            .toolbar {
                if model.details != nil {
                    ToolbarItem(placement: .topBarLeading) {
                        Button("Close") { model.reset() }
                    }
                }
            }
        }
    }
}

private struct StatusCard: View {
    @Bindable var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(model.watching ? "Listening for requests" : "Waiting for a request")
                .font(.headline)
            Text("Run `sudo` on your machine. With listening on, the request appears here by itself; otherwise open the link it prints, or paste it below.")
                .font(.callout)
                .foregroundStyle(.secondary)

            Button {
                model.toggleWatching()
            } label: {
                Label(
                    model.watching ? "Stop listening" : "Listen for requests",
                    systemImage: model.watching ? "stop.circle" : "ear"
                )
            }
            .buttonStyle(.borderedProminent)

            if let base = model.watchBase {
                Text(base.absoluteString)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            } else {
                Text("Daemon address")
                    .font(.caption.weight(.semibold))
                HStack {
                    TextField("https://fromarchy.tailf2a03a.ts.net", text: $model.daemonAddress)
                        .textFieldStyle(.roundedBorder)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                    Button("Save") { model.saveDaemonAddress() }
                        .buttonStyle(.bordered)
                }
            }
        }
    }
}

private struct PasteCard: View {
    @Bindable var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Approval link").font(.subheadline.weight(.semibold))
            TextField("https://fromarchy.tailf2a03a.ts.net/req/…", text: $model.pastedURL)
                .textFieldStyle(.roundedBorder)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(.URL)
            Button("Open") { model.openPasted() }
                .buttonStyle(.borderedProminent)
                .disabled(model.pastedURL.isEmpty)
        }
    }
}

private struct DeviceCard: View {
    @Bindable var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("This device").font(.subheadline.weight(.semibold))
            Label(model.bleStatus, systemImage: "wave.3.right")
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(model.publicKeyHex.isEmpty ? "no key" : model.publicKeyHex)
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
                .lineLimit(4)

            if !model.publicKeyHex.isEmpty {
                Button("Copy public key") {
                    UIPasteboard.general.string = model.publicKeyHex
                }
                .buttonStyle(.bordered)
            }

            Text("Enroll on the PC with:\n`fross-key enroll <hex> --id <name>`")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }
}

private struct ApprovalCard: View {
    @Bindable var model: AppModel
    let details: RequestDetails

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(details.cmd)
                .font(.system(.title3, design: .monospaced))
                .textSelection(.enabled)

            VStack(alignment: .leading, spacing: 6) {
                row("service", details.service)
                row("user", details.user)
                row("host", details.host)
                row("tty", details.tty)
            }
            .font(.callout)

            HStack(spacing: 12) {
                Button(role: .destructive) {
                    Task { await model.deny() }
                } label: {
                    Text("Deny").frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)

                Button {
                    Task { await model.approve() }
                } label: {
                    Text("Approve").frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
            }
            .disabled(model.busy)

            if model.busy {
                ProgressView().frame(maxWidth: .infinity)
            }
        }
        .padding(16)
        .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 14))
    }

    private func row(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label).foregroundStyle(.secondary)
            Spacer()
            Text(value).monospaced()
        }
    }
}

#Preview {
    ContentView(model: AppModel())
}
