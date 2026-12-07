// megarpc's private queries inside an iOS app: JSON-RPC to `PrivateRPC.url` is answered in
// process by the Rust client, so an Ethereum SDK built on URLSession (web3swift, web3.swift, or an
// app's own JSON-RPC code) uses it unchanged, with no local server and no port.
//
//     let client = try PrivateClient(config: config, transport: onionTransport, issuance: issuer)
//     PrivateRPC.install(client)                   // URLSession.shared and .default sessions
//     // or, for an SDK that makes its own sessions:
//     let session = URLSession(configuration: PrivateRPC.configuration())
//     // then point the SDK at PrivateRPC.url
//
// Balances, nonces and holdings are read by PIR; other requests go to megarpc anonymously, one
// token each (see the package README). Keep tokens ready with `client.refill()` in the background.
import Foundation

/// Where in-process JSON-RPC is answered.
public enum PrivateRPC {
    /// The URL SDKs point at. It is never resolved or connected to: `PrivateURLProtocol` answers it.
    public static let url = URL(string: "https://private-rpc.megarpc.invalid/")!

    private static let lock = NSLock()
    nonisolated(unsafe) private static var installed: PrivateClient?

    /// The client answering `url`.
    public static var client: PrivateClient? {
        lock.lock()
        defer { lock.unlock() }
        return installed
    }

    /// Answers requests to `url` with `client`, in sessions using the default configuration
    /// (`URLSession.shared` among them).
    public static func install(_ client: PrivateClient) {
        lock.lock()
        installed = client
        lock.unlock()
        URLProtocol.registerClass(PrivateURLProtocol.self)
    }

    /// `base` with `PrivateURLProtocol` first, for SDKs that create their own sessions.
    public static func configuration(_ base: URLSessionConfiguration = .default) -> URLSessionConfiguration {
        base.protocolClasses = [PrivateURLProtocol.self] + (base.protocolClasses ?? [])
        return base
    }

    /// One JSON-RPC method and its params (any JSON-encodable value), answered privately; the
    /// result as decoded JSON.
    public static func request(_ method: String, _ params: Any = [Any]()) async throws -> Any {
        guard let client = client else { throw PrivateRPCError.notInstalled }
        let paramsJson = String(data: try JSONSerialization.data(withJSONObject: params, options: [.fragmentsAllowed]), encoding: .utf8)!
        let result = try await client.request(method: method, paramsJson: paramsJson)
        return try JSONSerialization.jsonObject(with: Data(result.utf8), options: [.fragmentsAllowed])
    }
}

public enum PrivateRPCError: Error {
    case notInstalled
}

/// Answers HTTP requests to `PrivateRPC.url` with the installed client, in process.
public final class PrivateURLProtocol: URLProtocol, @unchecked Sendable {
    private var answering: Task<Void, Never>?

    public override class func canInit(with request: URLRequest) -> Bool {
        request.url?.host == PrivateRPC.url.host
    }

    public override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    public override func startLoading() {
        let body = request.httpBody ?? Self.read(request.httpBodyStream)
        let url = request.url ?? PrivateRPC.url
        answering = Task { [weak self] in
            guard let self else { return }
            guard let client = PrivateRPC.client else {
                self.client?.urlProtocol(self, didFailWithError: PrivateRPCError.notInstalled)
                return
            }
            let reply = await client.handleJson(body: body)
            let response = HTTPURLResponse(
                url: url, statusCode: 200, httpVersion: "HTTP/1.1",
                headerFields: ["Content-Type": "application/json", "Content-Length": String(reply.count)]
            )!
            self.client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            self.client?.urlProtocol(self, didLoad: reply)
            self.client?.urlProtocolDidFinishLoading(self)
        }
    }

    public override func stopLoading() {
        answering?.cancel()
    }

    /// A request body URLSession handed over as a stream.
    private static func read(_ stream: InputStream?) -> Data {
        guard let stream else { return Data() }
        stream.open()
        defer { stream.close() }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while stream.hasBytesAvailable {
            let n = stream.read(&buffer, maxLength: buffer.count)
            if n <= 0 { break }
            data.append(buffer, count: n)
        }
        return data
    }
}

/// A transport over URLSession to a URL: direct, so it hides nothing (`isAnonymous` is false). An
/// app's anonymous network implements `PrivateTransport` the same way.
public final class URLSessionTransport: PrivateTransport, @unchecked Sendable {
    private let base: URL
    private let session: URLSession

    public init(endpoint: URL, session: URLSession = URLSession(configuration: .ephemeral)) {
        self.base = endpoint
        self.session = session
    }

    public func post(body: Data, unlinkable: Bool) async throws -> Data {
        var request = URLRequest(url: base.appendingPathComponent("v1"))
        request.httpMethod = "POST"
        request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        request.httpBody = body
        return try await send(request)
    }

    public func info() async throws -> Data {
        try await send(URLRequest(url: base.appendingPathComponent("v1/info")))
    }

    public func isAnonymous() -> Bool {
        false
    }

    private func send(_ request: URLRequest) async throws -> Data {
        do {
            let (data, response) = try await session.data(for: request)
            let status = (response as? HTTPURLResponse)?.statusCode ?? 0
            guard (200..<300).contains(status) else {
                throw TransportError.Failed(reason: "HTTP \(status)")
            }
            return data
        } catch let error as TransportError {
            throw error
        } catch {
            throw TransportError.Failed(reason: error.localizedDescription)
        }
    }
}
