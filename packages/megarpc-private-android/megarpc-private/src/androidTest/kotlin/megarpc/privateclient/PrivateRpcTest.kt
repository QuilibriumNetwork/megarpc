// Runs on a device or emulator against `cargo run -p megarpc-private --features testing --example
// test-endpoint -- 127.0.0.1:18549` on the host (10.0.2.2 from the emulator); the fixture's
// verifying key and holder come as instrumentation arguments `key` and `holder`.
package megarpc.privateclient

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.web3j.protocol.Web3j
import org.web3j.protocol.core.DefaultBlockParameterName
import org.web3j.protocol.http.HttpService
import uniffi.megarpc_private_mobile.PrivateClient
import uniffi.megarpc_private_mobile.PrivateClientConfig
import uniffi.megarpc_private_mobile.PrivateTransport
import java.math.BigInteger

@RunWith(AndroidJUnit4::class)
class PrivateRpcTest {
    private val args = InstrumentationRegistry.getArguments()
    private val url = args.getString("url") ?: "http://10.0.2.2:18549"
    private val key = (args.getString("key") ?: error("pass -e key <hex>")).chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    private val holder = args.getString("holder") ?: "0x1111111111111111111111111111111111111111"

    private fun client(transport: PrivateTransport? = null) = PrivateClient(
        PrivateClientConfig(31337uL, url, key, "test-key", true, 8u, 0u, 0u, false),
        transport,
        null,
    )

    /** Issues tokens, waits for their epoch to close (the fixture closes one a second), proves them. */
    private suspend fun fund(client: PrivateClient): Double {
        client.refill()
        delay(1500)
        val start = System.nanoTime()
        val ready = client.refill()
        assertTrue("tokens ready: $ready", ready >= 8u)
        return (System.nanoTime() - start) / 1e6 / ready.toDouble()
    }

    @Test
    fun requestsAnswerPrivately(): Unit = runBlocking {
        val client = client()
        val perToken = fund(client)
        val start = System.nanoTime()
        assertEquals("\"0xf4240\"", client.request("eth_getBalance", """["$holder", "latest"]"""))
        val first = (System.nanoTime() - start) / 1e6
        val again = System.nanoTime()
        assertEquals("\"0x7\"", client.request("eth_getTransactionCount", """["$holder"]"""))
        val lookup = (System.nanoTime() - again) / 1e6
        Log.i("megarpc", "timing: prove a token %.0f ms, register and look up %.0f ms, look up %.0f ms".format(perToken, first, lookup))
        // the status, answered in process: the holder is registered now
        val status = client.status(holder)
        assertEquals(true, status.address?.registered)
        assertEquals(true, status.address?.canQuery)
    }

    @Test
    fun okHttpSdksAreAnsweredInProcess(): Unit = runBlocking {
        val client = client()
        fund(client)
        val http = PrivateRpc.okHttp(client)
        // what an SDK built on OkHttp sends, to PrivateRpc.URL: no server behind it
        val body = """[{"jsonrpc":"2.0","id":7,"method":"eth_getBalance","params":["$holder","latest"]},
                      {"jsonrpc":"2.0","id":8,"method":"eth_chainId","params":[]}]"""
        val reply = http.newCall(
            Request.Builder().url(PrivateRpc.URL).post(body.toRequestBody("application/json".toMediaType())).build()
        ).execute().use { it.body!!.string() }
        assertTrue(reply, reply.contains("\"id\":7") && reply.contains("\"result\":\"0xf4240\"") && reply.contains("0x7a69"))
        // web3j, unchanged, pointed at the private URL
        val web3 = Web3j.build(HttpService(PrivateRpc.URL, http))
        assertEquals(BigInteger.valueOf(1_000_000), web3.ethGetBalance(holder, DefaultBlockParameterName.LATEST).send().balance)
        assertEquals(BigInteger.valueOf(7), web3.ethGetTransactionCount(holder, DefaultBlockParameterName.LATEST).send().transactionCount)
        assertEquals(BigInteger.valueOf(31337), web3.ethChainId().send().chainId)
    }

    @Test
    fun anAppTransportCarriesTheRequests(): Unit = runBlocking {
        // the app's own transport (here OkHttp, direct): Rust calls into Kotlin for every request
        val client = client(OkHttpTransport(url, OkHttpClient()))
        fund(client)
        assertEquals("\"0x7\"", client.request("eth_getTransactionCount", """["$holder", "latest"]"""))
    }
}
