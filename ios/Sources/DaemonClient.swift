import Foundation

struct RequestDetails: Decodable {
    let token: String
    let service: String
    let user: String
    let tty: String
    let host: String
    let cmd: String
    let signingBytes: String
    let issued: Int
    let expires: Int
    let status: String

    enum CodingKeys: String, CodingKey {
        case token, service, user, tty, host, cmd, issued, expires, status
        case signingBytes = "signing_bytes"
    }
}

enum DaemonError: Error, LocalizedError {
    case notAnApprovalURL
    case http(Int, String)
    case transport(String)
    case malformedResponse

    var errorDescription: String? {
        switch self {
        case .notAnApprovalURL: "That is not a FrossKey approval URL."
        case .http(let code, let body): "Server returned \(code). \(body)"
        case .transport(let message): message
        case .malformedResponse: "Unexpected response from the daemon."
        }
    }
}

/// A pending request: where the daemon is and which token to act on.
struct ApprovalTarget: Equatable {
    let baseURL: URL
    let token: String

    init?(url: URL) {
        guard url.scheme == "http" || url.scheme == "https" else { return nil }
        let parts = url.path.split(separator: "/").map(String.init)
        guard parts.count >= 2,
              parts[parts.count - 2] == "req" || parts[parts.count - 2] == "r"
        else { return nil }
        guard let host = url.host else { return nil }

        var components = URLComponents()
        components.scheme = url.scheme
        components.host = host
        components.port = url.port
        guard let base = components.url else { return nil }

        self.baseURL = base
        self.token = parts[parts.count - 1]
    }

    var approvalURL: URL {
        baseURL.appendingPathComponent("req").appendingPathComponent(token)
    }
}

struct DaemonClient {
    let target: ApprovalTarget

    private var session: URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 30
        config.waitsForConnectivity = false
        return URLSession(configuration: config)
    }

    func details() async throws -> RequestDetails {
        var request = URLRequest(url: target.approvalURL)
        request.httpMethod = "GET"
        let (data, response) = try await send(request)
        try check(response, data)
        do {
            return try JSONDecoder().decode(RequestDetails.self, from: data)
        } catch {
            throw DaemonError.malformedResponse
        }
    }

    /// Returns the device id the daemon matched, for display in the UI.
    func approve(signature: String) async throws -> String {
        try await post(path: "", body: ["signature": signature], expect: "approved")
    }

    func deny() async throws -> String {
        try await post(path: "/deny", body: [:], expect: "denied")
    }

    private func post(path: String, body: [String: String], expect: String) async throws -> String {
        var url = target.approvalURL
        if !path.isEmpty { url = URL(string: url.absoluteString + path) ?? url }

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: body)

        let (data, response) = try await send(request)
        try check(response, data)

        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        let status = json?["status"] as? String
        guard status == expect else { throw DaemonError.malformedResponse }
        return json?["device_id"] as? String ?? "device"
    }

    private func send(_ request: URLRequest) async throws -> (Data, URLResponse) {
        do {
            return try await session.data(for: request)
        } catch {
            throw DaemonError.transport(error.localizedDescription)
        }
    }

    private func check(_ response: URLResponse, _ data: Data) throws {
        guard let http = response as? HTTPURLResponse else {
            throw DaemonError.malformedResponse
        }
        guard (200..<300).contains(http.statusCode) else {
            throw DaemonError.http(http.statusCode, String(decoding: data, as: UTF8.self))
        }
    }
}

struct PendingItem: Decodable {
    let token: String
    let code: String
    let cmd: String
    let service: String
}

private struct PendingResponse: Decodable {
    let pending: [PendingItem]
}

extension DaemonClient {
    /// Poll for a pending request while the app is in the foreground. This is what
    /// makes the approval appear on its own, without opening a link.
    static func pending(at base: URL) async throws -> [PendingItem] {
        var request = URLRequest(url: base.appendingPathComponent("pending"))
        request.httpMethod = "GET"

        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 8
        let session = URLSession(configuration: config)

        do {
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                throw DaemonError.malformedResponse
            }
            return try JSONDecoder().decode(PendingResponse.self, from: data).pending
        } catch let error as DaemonError {
            throw error
        } catch {
            throw DaemonError.transport(error.localizedDescription)
        }
    }
}
