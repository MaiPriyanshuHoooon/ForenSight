package app.forensight.collector

import android.app.Activity
import android.net.LocalServerSocket
import android.net.LocalSocket
import android.os.Build
import android.os.Bundle
import android.os.Process
import java.io.BufferedWriter
import java.io.OutputStreamWriter
import java.security.MessageDigest

/**
 * The ForenSight Collector agent (Gateway #26, android-collector/PROTOCOL.md).
 *
 * Started by the host with a nonce and `auth` = SHA-256 of a secret. Opens the abstract socket
 * `forensight-<nonce>` and streams to the FIRST connection that (a) comes from adbd (peer uid 2000, shell) and
 * (b) sends the secret as its first line; any other connection is closed unanswered (at most [MAX_ATTEMPTS]).
 * Then it streams every artifact as NDJSON, closes and finishes. It writes nothing to the phone's storage and
 * holds no INTERNET permission.
 */
class CollectorActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val nonce = intent.getStringExtra("nonce")
        val auth = intent.getStringExtra("auth")
        if (nonce == null || !NONCE.matches(nonce) || auth == null || !AUTH.matches(auth)) {
            finish() // not started by the host: do nothing at all
            return
        }
        Thread({ serve(nonce, auth) }, "forensight-collector").start()
    }

    /** True when [socket] is adbd's forward carrying the host's secret (PROTOCOL.md §Transport). */
    private fun authenticate(socket: LocalSocket, auth: String): Boolean = try {
        checkSecret(socket, auth)
    } catch (_: java.io.IOException) {
        false // includes the read timeout: a connection that stays silent loses its turn
    }

    private fun checkSecret(socket: LocalSocket, auth: String): Boolean {
        if (socket.peerCredentials.uid != Process.SHELL_UID) return false
        socket.soTimeout = SECRET_TIMEOUT_MS // a silent connection must not hold the only listener forever
        val input = socket.inputStream
        val line = java.io.ByteArrayOutputStream()
        while (line.size() <= SECRET_LINE_MAX) {
            val b = input.read()
            if (b < 0) return false
            if (b == '\n'.code) break
            line.write(b)
        }
        if (line.size() > SECRET_LINE_MAX) return false
        val digest = MessageDigest.getInstance("SHA-256").digest(line.toByteArray())
        val expected = auth.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        if (!MessageDigest.isEqual(digest, expected)) return false
        socket.soTimeout = 0 // authenticated: the host sends nothing more, and writes are not bounded by it
        return true
    }

    private fun serve(nonce: String, auth: String) {
        try {
            LocalServerSocket("forensight-$nonce").use { server ->
                var socket: LocalSocket? = null
                for (attempt in 1..MAX_ATTEMPTS) {
                    val candidate = server.accept()
                    if (authenticate(candidate, auth)) { socket = candidate; break }
                    candidate.close() // not the host: nothing is said to it
                }
                (socket ?: return).use { conn ->
                    val out = Ndjson(BufferedWriter(OutputStreamWriter(conn.outputStream, Charsets.UTF_8), 64 * 1024))
                    out.write("hello") {
                        put("nonce", nonce)
                        put("protocol", PROTOCOL)
                        put("agent_version", AGENT_VERSION)
                        put("sdk", Build.VERSION.SDK_INT)
                        put("package", packageName)
                    }
                    val counts = linkedMapOf<String, Int>()
                    val readers = Readers(this, out)
                    for ((artifact, reader) in readers.all()) {
                        try {
                            counts[artifact] = reader()
                            out.write("done") { put("artifact", artifact); put("count", counts[artifact]) }
                        } catch (t: Throwable) {
                            // One reader failing (e.g. a SecurityException on an OEM build) never stops the others;
                            // the host runs its ADB fallback for this artifact.
                            out.write("error") { put("artifact", artifact); put("message", "${t.javaClass.simpleName}: ${t.message}") }
                        }
                    }
                    out.write("end") { put("counts", org.json.JSONObject(counts as Map<*, *>)) }
                    out.flush()
                }
            }
        } catch (_: Throwable) {
            // Nothing to report to: the host sees a missing/short stream and discloses it.
        } finally {
            runOnUiThread { finishAndRemoveTask() }
        }
    }

    companion object {
        const val PROTOCOL = 2
        const val AGENT_VERSION = "1.0"
        private val NONCE = Regex("^[0-9a-f]{32}$")
        private val AUTH = Regex("^[0-9a-f]{64}$")
        private const val MAX_ATTEMPTS = 5
        private const val SECRET_LINE_MAX = 128
        private const val SECRET_TIMEOUT_MS = 5_000
    }
}
