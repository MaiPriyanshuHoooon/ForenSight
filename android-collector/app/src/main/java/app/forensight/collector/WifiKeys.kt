package app.forensight.collector

import android.os.Build
import android.os.Bundle
import android.os.IBinder
import org.json.JSONArray
import org.json.JSONObject
import java.lang.reflect.InvocationTargetException
import kotlin.system.exitProcess

/**
 * Saved Wi-Fi keys for the host (PROTOCOL.md "Wi-Fi key helper"). NOT part of the app's own run: the host starts it with
 * `CLASSPATH=<installed base.apk> app_process /system/bin app.forensight.collector.WifiKeys`, so it runs as the adb shell user (uid 2000),
 * which Android 11+ allows to call IWifiManager.getPrivilegedConfiguredNetworks (the way WiFiList and Shizuku apps do).
 * Prints NDJSON to stdout and writes nothing to the phone. Every failure is a `wifi_status` line, never a crash.
 */
object WifiKeys {

    private val PACKAGES = listOf("com.android.shell", "shell") // WiFiList passes the bare user name; AppOps accepts either for uid 2000

    @JvmStatic
    fun main(args: Array<String>) {
        try {
            run()
        } catch (t: Throwable) {
            status("error", "${t.javaClass.simpleName}: ${t.message}")
        }
        System.out.flush()
        exitProcess(0)
    }

    private fun status(state: String, message: String?, count: Int? = null) {
        val o = JSONObject().put("t", "wifi_status").put("state", state).put("sdk", Build.VERSION.SDK_INT)
        if (message != null) o.put("message", message)
        if (count != null) o.put("count", count)
        println(o.toString())
    }

    private fun run() {
        if (Build.VERSION.SDK_INT < 30) { status("unsupported", "needs Android 11 or later, or root"); return }
        val binder = Class.forName("android.os.ServiceManager").getMethod("getService", String::class.java).invoke(null, "wifi") as? IBinder
        if (binder == null) { status("error", "the wifi service was not found"); return }
        val iface = Class.forName("android.net.wifi.IWifiManager")
        val service = Class.forName("android.net.wifi.IWifiManager\$Stub").getMethod("asInterface", IBinder::class.java).invoke(null, binder)
        val method = iface.methods.filter { it.name == "getPrivilegedConfiguredNetworks" }.maxByOrNull { it.parameterTypes.size }
        if (method == null) { status("unsupported", "this Android version has no getPrivilegedConfiguredNetworks"); return }
        var lastWhy = "the service returned nothing"
        for (pkg in PACKAGES) {
            val result = try {
                method.invoke(service, *arguments(method.parameterTypes, pkg))
            } catch (e: InvocationTargetException) {
                lastWhy = "${e.targetException.javaClass.simpleName}: ${e.targetException.message}"
                continue
            }
            if (result == null) { lastWhy = "refused (null result; location services may need to be on, or the shell user lacks the credential permission)"; continue }
            @Suppress("UNCHECKED_CAST")
            val list = (result.javaClass.getMethod("getList").invoke(result) as? List<Any>).orEmpty()
            var n = 0
            for (cfg in list) { println(describe(cfg).toString()); n++ }
            status("ok", null, n)
            return
        }
        status("refused", lastWhy)
    }

    /** One argument per declared parameter type: the caller package, a null feature id, an extras Bundle carrying the attribution source. */
    private fun arguments(types: Array<Class<*>>, pkg: String): Array<Any?> {
        var strings = 0
        return Array(types.size) { i ->
            when {
                types[i] == String::class.java -> if (strings++ == 0) pkg else null
                types[i] == Bundle::class.java -> Bundle().also { b -> attribution(pkg)?.let { b.putParcelable("EXTRA_PARAM_KEY_ATTRIBUTION_SOURCE", it as android.os.Parcelable) } }
                else -> null
            }
        }
    }

    // Android 12L+ reads the caller from this; absent on older builds, where the extras are ignored.
    private fun attribution(pkg: String): Any? = try {
        val c = Class.forName("android.content.AttributionSource")
        try {
            c.getConstructor(Int::class.javaPrimitiveType, String::class.java, String::class.java, Set::class.java, c).newInstance(2000, pkg, null, null, null)
        } catch (_: NoSuchMethodException) {
            c.getConstructor(Int::class.javaPrimitiveType, String::class.java, String::class.java).newInstance(2000, pkg, null)
        }
    } catch (_: Throwable) { null }

    private fun describe(cfg: Any): JSONObject {
        val c = cfg.javaClass
        fun field(name: String): Any? = try { c.getField(name).get(cfg) } catch (_: Throwable) { null }
        val o = JSONObject().put("t", "wifi")
        (field("SSID") as? String)?.let { o.put("ssid", it) }
        (field("networkId") as? Int)?.let { o.put("id", it) }
        (field("preSharedKey") as? String)?.let { o.put("psk", it) }
        (field("hiddenSSID") as? Boolean)?.let { o.put("hidden", it) }
        val wep = JSONArray()
        (field("wepKeys") as? Array<*>)?.forEach { if (it is String && it.isNotEmpty()) wep.put(it) }
        if (wep.length() > 0) o.put("wep", wep)
        (field("wepTxKeyIndex") as? Int)?.let { o.put("wep_tx_index", it) }
        val km = JSONArray()
        (field("allowedKeyManagement") as? java.util.BitSet)?.let { bs -> var i = bs.nextSetBit(0); while (i >= 0) { km.put(i); i = bs.nextSetBit(i + 1) } }
        o.put("km", km)
        // Enterprise identity (never its password): WifiEnterpriseConfig.getIdentity() / getEapMethod().
        try {
            field("enterpriseConfig")?.let { e ->
                (e.javaClass.getMethod("getIdentity").invoke(e) as? String)?.takeIf { it.isNotEmpty() }?.let { o.put("identity", it) }
                (e.javaClass.getMethod("getEapMethod").invoke(e) as? Int)?.let { o.put("eap", it) }
            }
        } catch (_: Throwable) { /* optional */ }
        // Networks the person did not join (Passpoint, app suggestion, temporary, carrier): the host skips them when no list entry matches.
        val notUser = (field("FQDN") as? String)?.isNotEmpty() == true || field("fromWifiNetworkSuggestion") == true ||
            field("fromWifiNetworkSpecifier") == true || field("ephemeral") == true || ((field("carrierId") as? Int) ?: -1) > 0
        if (notUser) o.put("not_user", true)
        return o
    }
}
