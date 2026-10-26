package app.forensight.collector

import android.app.Activity
import android.net.LocalServerSocket
import android.os.Build
import android.os.Bundle
import java.io.BufferedWriter
import java.io.OutputStreamWriter

/**
 * The ForenSight Collector agent (Gateway #26, android-collector/PROTOCOL.md).
 *
 * Started by the host with a nonce. Opens the abstract socket `forensight-<nonce>`, accepts EXACTLY ONE
 * connection (the one adb forwards from the examiner's computer), streams every artifact as NDJSON, then
 * closes and finishes. It writes nothing to the phone's storage and holds no INTERNET permission.
 */
class CollectorActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val nonce = intent.getStringExtra("nonce")
        if (nonce == null || !NONCE.matches(nonce)) {
            finish() // not started by the host: do nothing at all
            return
        }
        Thread({ serve(nonce) }, "forensight-collector").start()
    }

    private fun serve(nonce: String) {
        try {
            LocalServerSocket("forensight-$nonce").use { server ->
                server.accept().use { socket ->
                    val out = Ndjson(BufferedWriter(OutputStreamWriter(socket.outputStream, Charsets.UTF_8), 64 * 1024))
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
        const val PROTOCOL = 1
        const val AGENT_VERSION = "1.0"
        private val NONCE = Regex("^[0-9a-f]{32}$")
    }
}
