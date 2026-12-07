// megarpc's private queries inside an Android app: JSON-RPC to PrivateRpc.URL is answered in
// process by the Rust client, so an Ethereum SDK built on OkHttp (web3j, or an app's own JSON-RPC
// code) uses it unchanged, with no local server and no port.
//
//     val client = PrivateClient(config, onionTransport, issuer)
//     val http = PrivateRpc.okHttp(client)                       // or add PrivateInterceptor yourself
//     val web3 = Web3j.build(HttpService(PrivateRpc.URL, http))  // web3j, unchanged
//
// Balances, nonces and holdings are read by PIR; other requests go to megarpc anonymously, one
// token each. Keep tokens ready with client.refill() in the background.
package megarpc.privateclient

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import okhttp3.Call
import okhttp3.Callback
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import uniffi.megarpc_private_mobile.PrivateClient
import uniffi.megarpc_private_mobile.PrivateTransport
import uniffi.megarpc_private_mobile.TransportException
import java.io.IOException
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

object PrivateRpc {
    /** The host SDKs are pointed at. It is never resolved or connected to. */
    const val HOST = "private-rpc.megarpc.invalid"

    /** The URL SDKs are pointed at: answered in process by [PrivateInterceptor]. */
    const val URL = "https://$HOST/"

    private val JSON = "application/json".toMediaType()

    /** An OkHttp client (built on [base]) answering [URL] in process with [client]. */
    fun okHttp(client: PrivateClient, base: OkHttpClient = OkHttpClient()): OkHttpClient =
        base.newBuilder().addInterceptor(PrivateInterceptor(client)).build()

    /** One JSON-RPC method (params as JSON), answered privately; the result as JSON. */
    suspend fun request(client: PrivateClient, method: String, paramsJson: String = "[]"): String =
        client.request(method, paramsJson)

    internal fun json(bytes: ByteArray) = bytes.toResponseBody(JSON)
}

/** Answers requests to [PrivateRpc.URL] with [client], before OkHttp connects anywhere. */
class PrivateInterceptor(private val client: PrivateClient) : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()
        if (request.url.host != PrivateRpc.HOST) return chain.proceed(request)
        val body = request.body?.let { b -> Buffer().also { b.writeTo(it) }.readByteArray() } ?: ByteArray(0)
        // interceptors run on OkHttp's own threads; wait for the answer there
        val reply = runBlocking { client.handleJson(body) }
        return Response.Builder()
            .request(request)
            .protocol(Protocol.HTTP_1_1)
            .code(200)
            .message("OK")
            .body(PrivateRpc.json(reply))
            .build()
    }
}

/**
 * A transport over OkHttp to [endpoint]: direct, so it hides nothing ([isAnonymous] is false).
 * An app's anonymous network implements [PrivateTransport] the same way.
 */
class OkHttpTransport(private val endpoint: String, private val http: OkHttpClient = OkHttpClient()) : PrivateTransport {
    private val base = endpoint.trimEnd('/')

    override suspend fun post(body: ByteArray, unlinkable: Boolean): ByteArray =
        send(Request.Builder().url("$base/v1").post(body.toRequestBody("application/octet-stream".toMediaType())).build())

    override suspend fun info(): ByteArray = send(Request.Builder().url("$base/v1/info").build())

    override fun isAnonymous(): Boolean = false

    private suspend fun send(request: Request): ByteArray = withContext(Dispatchers.IO) {
        suspendCancellableCoroutine { cont ->
            val call = http.newCall(request)
            cont.invokeOnCancellation { call.cancel() }
            call.enqueue(object : Callback {
                override fun onFailure(call: Call, e: IOException) {
                    cont.resumeWithException(TransportException.Failed(e.message ?: "transport failed"))
                }

                override fun onResponse(call: Call, response: Response) {
                    response.use {
                        if (!it.isSuccessful) {
                            cont.resumeWithException(TransportException.Failed("HTTP ${it.code}"))
                        } else {
                            cont.resume(it.body?.bytes() ?: ByteArray(0))
                        }
                    }
                }
            })
        }
    }
}
