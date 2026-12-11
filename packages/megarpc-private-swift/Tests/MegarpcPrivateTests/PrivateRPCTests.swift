// Runs against `cargo run -p megarpc-private --features testing --example test-endpoint`, whose
// JSON line gives MEGARPC_TEST_URL, MEGARPC_TEST_KEY (hex), MEGARPC_TEST_API_KEY and
// MEGARPC_TEST_HOLDER (xcodebuild passes them with a TEST_RUNNER_ prefix).
import Foundation
import XCTest
@testable import MegarpcPrivate

final class PrivateRPCTests: XCTestCase {
    struct Fixture {
        let url: URL
        let key: Data
        let apiKey: String
        let holder: String
    }

    static func fixture() throws -> Fixture {
        let env = ProcessInfo.processInfo.environment
        guard let url = env["MEGARPC_TEST_URL"], let key = env["MEGARPC_TEST_KEY"],
              let apiKey = env["MEGARPC_TEST_API_KEY"], let holder = env["MEGARPC_TEST_HOLDER"]
        else { throw XCTSkip("no test endpoint (MEGARPC_TEST_URL)") }
        var bytes = Data()
        var hex = Substring(key)
        while !hex.isEmpty {
            bytes.append(UInt8(hex.prefix(2), radix: 16)!)
            hex = hex.dropFirst(2)
        }
        return Fixture(url: URL(string: url)!, key: bytes, apiKey: apiKey, holder: holder)
    }

    static func client(_ f: Fixture, transport: PrivateTransport? = nil) throws -> PrivateClient {
        let config = PrivateClientConfig(
            chainId: 31337, endpoint: f.url.absoluteString, verifyingKey: f.key, apiKey: f.apiKey,
            allowDirect: true, poolTarget: 8, jitterMinMs: 0, jitterMaxMs: 0, oneShot: false
        )
        return try PrivateClient(config: config, transport: transport, issuance: nil)
    }

    /// Issues tokens, waits for their epoch to close (the fixture closes one a second), proves them.
    static func fund(_ client: PrivateClient) async throws -> TimeInterval {
        _ = try await client.refill()
        try await Task.sleep(nanoseconds: 1_500_000_000)
        let start = Date()
        let ready = try await client.refill()
        let elapsed = Date().timeIntervalSince(start)
        XCTAssertGreaterThanOrEqual(ready, 8)
        return elapsed / Double(ready)
    }

    func testRequestsAnswerPrivately() async throws {
        let f = try Self.fixture()
        let client = try Self.client(f)
        let perToken = try await Self.fund(client)
        let start = Date()
        let balance = try await client.request(method: "eth_getBalance", paramsJson: "[\"\(f.holder)\", \"latest\"]")
        let first = Date().timeIntervalSince(start)
        XCTAssertEqual(balance, "\"0xf4240\"")
        let again = Date()
        let nonce = try await client.request(method: "eth_getTransactionCount", paramsJson: "[\"\(f.holder)\"]")
        let lookup = Date().timeIntervalSince(again)
        XCTAssertEqual(nonce, "\"0x7\"")
        // the status, answered in process: the holder is registered now
        let status = try client.status(address: f.holder)
        XCTAssertEqual(status.address?.registered, true)
        XCTAssertEqual(status.address?.canQuery, true)
        XCTAssertEqual(status.poolTarget, 8)
        let state = try client.exportState()
        XCTAssertFalse(state.isEmpty)
        print(String(format: "timing: prove a token %.0f ms, register and look up %.0f ms, look up %.0f ms",
                     perToken * 1000, first * 1000, lookup * 1000))
    }

    func testURLSessionSDKsAreAnsweredInProcess() async throws {
        let f = try Self.fixture()
        let client = try Self.client(f)
        _ = try await Self.fund(client)
        PrivateRPC.install(client)
        // what an SDK built on URLSession sends, to PrivateRPC.url: no server behind it
        var request = URLRequest(url: PrivateRPC.url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data("""
            [{"jsonrpc":"2.0","id":7,"method":"eth_getBalance","params":["\(f.holder)","latest"]},
             {"jsonrpc":"2.0","id":8,"method":"eth_chainId","params":[]}]
            """.utf8)
        let (data, response) = try await URLSession.shared.data(for: request)
        XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 200)
        let replies = try JSONSerialization.jsonObject(with: data) as! [[String: Any]]
        XCTAssertEqual(replies[0]["id"] as? Int, 7)
        XCTAssertEqual(replies[0]["result"] as? String, "0xf4240")
        XCTAssertEqual(replies[1]["result"] as? String, "0x7a69")
        // and a session an SDK makes itself
        let own = URLSession(configuration: PrivateRPC.configuration(.ephemeral))
        let (again, _) = try await own.data(for: request)
        XCTAssertEqual(again, data)
        let tokens = try await PrivateRPC.request("megarpc_getTokens", ["chainId": 31337, "owner": f.holder]) as! [[String: Any]]
        XCTAssertEqual(tokens.first?["balance"] as? String, "4200")
    }

    func testAnAppTransportCarriesTheRequests() async throws {
        let f = try Self.fixture()
        // the app's own transport (here URLSession, direct): Rust calls into Swift for every request
        let client = try Self.client(f, transport: URLSessionTransport(endpoint: f.url))
        _ = try await Self.fund(client)
        let nonce = try await client.request(method: "eth_getTransactionCount", paramsJson: "[\"\(f.holder)\", \"latest\"]")
        XCTAssertEqual(nonce, "\"0x7\"")
    }
}
