package app.forensight.collector

import android.accounts.AccountManager
import android.annotation.SuppressLint
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.database.Cursor
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.CalendarContract
import android.provider.CallLog
import android.provider.ContactsContract
import android.provider.MediaStore
import android.provider.Telephony
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager
import java.security.MessageDigest
import java.util.TimeZone

/**
 * One reader per artifact (PROTOCOL.md "Artifact names"). Each reads a content provider or framework
 * service READ-ONLY and writes its records; it returns how many it wrote. Nothing is cached on the phone.
 * Column names are the framework's public contract constants, so OEM providers are read the same way.
 */
class Readers(private val ctx: Context, private val out: Ndjson) {

    private val resolver = ctx.contentResolver

    fun all(): List<Pair<String, () -> Int>> = listOf(
        "device" to ::device,
        "sms" to ::sms,
        "mms" to ::mms,
        "calls" to ::calls,
        "contacts" to ::contacts,
        "calendar" to ::calendar,
        "apps" to ::apps,
        "usage" to ::usage,
        "media" to ::media,
        "bluetooth" to ::bluetooth,
        "accounts" to ::accounts,
    )

    // ---- device ----------------------------------------------------------------------------------

    @SuppressLint("MissingPermission", "HardwareIds")
    private fun device(): Int {
        val tm = ctx.getSystemService(TelephonyManager::class.java)
        val numbers = mutableListOf<String?>()
        try {
            val sm = ctx.getSystemService(SubscriptionManager::class.java)
            sm?.activeSubscriptionInfoList?.forEach { info ->
                numbers += if (Build.VERSION.SDK_INT >= 33) sm.getPhoneNumber(info.subscriptionId) else @Suppress("DEPRECATION") info.number
            }
        } catch (_: SecurityException) { /* number is optional */ }
        out.write("device") {
            put("manufacturer", Build.MANUFACTURER)
            put("model", Build.MODEL)
            put("brand", Build.BRAND)
            put("device", Build.DEVICE)
            put("android_version", Build.VERSION.RELEASE)
            put("sdk", Build.VERSION.SDK_INT)
            put("security_patch", Build.VERSION.SECURITY_PATCH)
            put("build_fingerprint", Build.FINGERPRINT)
            put("timezone", TimeZone.getDefault().id)
            put("device_name", android.provider.Settings.Global.getString(resolver, "device_name"))
            put("sim_operator", tm?.simOperatorName)
            put("phone_numbers", jsonArray(numbers))
        }
        return 1
    }

    // ---- messages --------------------------------------------------------------------------------

    private fun sms(): Int = query(Telephony.Sms.CONTENT_URI) { c ->
        out.write("sms") {
            put("id", c.long("_id"))
            put("thread_id", c.long(Telephony.Sms.THREAD_ID))
            put("address", c.str(Telephony.Sms.ADDRESS))
            put("date", c.long(Telephony.Sms.DATE))
            put("date_sent", c.long(Telephony.Sms.DATE_SENT))
            put("type", c.long(Telephony.Sms.TYPE))
            put("read", c.long(Telephony.Sms.READ))
            put("seen", c.long(Telephony.Sms.SEEN))
            put("body", c.str(Telephony.Sms.BODY))
            put("sub_id", c.long(Telephony.Sms.SUBSCRIPTION_ID))
            put("service_center", c.str(Telephony.Sms.SERVICE_CENTER))
        }
    }

    /** One record per MMS with every part merged (Gateway #26 §7). Attachment bytes are hashed here, never sent. */
    private fun mms(): Int = query(Telephony.Mms.CONTENT_URI) { c ->
        val id = c.long("_id") ?: return@query
        val addresses = org.json.JSONArray()
        query(Uri.parse("content://mms/$id/addr"), required = false) { a ->
            addresses.put(org.json.JSONObject().put("address", a.str("address")).put("type", a.long("type")))
        }
        val parts = org.json.JSONArray()
        query(Uri.parse("content://mms/part"), "${Telephony.Mms.Part.MSG_ID} = ?", arrayOf(id.toString()), required = false) { p ->
            val partId = p.long("_id")
            val ct = p.str(Telephony.Mms.Part.CONTENT_TYPE)
            val part = org.json.JSONObject()
                .put("seq", p.long(Telephony.Mms.Part.SEQ))
                .put("ct", ct)
                .put("name", p.str(Telephony.Mms.Part.NAME) ?: p.str(Telephony.Mms.Part.FILENAME))
            if (ct == "text/plain") {
                part.put("text", p.str(Telephony.Mms.Part.TEXT))
            } else if (partId != null && p.str(Telephony.Mms.Part._DATA) != null) {
                hash(Uri.parse("content://mms/part/$partId"))?.let { (sha, size) -> part.put("sha256", sha).put("size", size) }
            }
            parts.put(part)
        }
        out.write("mms") {
            put("id", id)
            put("thread_id", c.long(Telephony.Mms.THREAD_ID))
            put("date_s", c.long(Telephony.Mms.DATE))
            put("date_sent_s", c.long(Telephony.Mms.DATE_SENT))
            put("msg_box", c.long(Telephony.Mms.MESSAGE_BOX))
            put("read", c.long(Telephony.Mms.READ))
            put("subject", c.str(Telephony.Mms.SUBJECT))
            put("addresses", addresses)
            put("parts", parts)
        }
    }

    private fun calls(): Int = query(CallLog.Calls.CONTENT_URI) { c ->
        out.write("call") {
            put("id", c.long("_id"))
            put("number", c.str(CallLog.Calls.NUMBER))
            put("name", c.str(CallLog.Calls.CACHED_NAME))
            put("date", c.long(CallLog.Calls.DATE))
            put("duration_s", c.long(CallLog.Calls.DURATION))
            put("type", c.long(CallLog.Calls.TYPE))
            put("sub_id", c.str(CallLog.Calls.PHONE_ACCOUNT_ID))
            put("phone_account", c.str(CallLog.Calls.PHONE_ACCOUNT_COMPONENT_NAME))
            put("features", c.long(CallLog.Calls.FEATURES))
            put("geocoded_location", c.str(CallLog.Calls.GEOCODED_LOCATION))
            put("is_read", c.long(CallLog.Calls.IS_READ))
        }
    }

    // ---- people and schedule ---------------------------------------------------------------------

    private fun contacts(): Int {
        class Acc(var name: String? = null, val numbers: MutableList<String?> = mutableListOf(), val emails: MutableList<String?> = mutableListOf(),
                  var org: String? = null, val accounts: MutableSet<String?> = mutableSetOf(),
                  var times: Long? = null, var last: Long? = null, var starred: Long? = null)
        val byId = linkedMapOf<Long, Acc>()
        query(ContactsContract.Data.CONTENT_URI) { d ->
            val id = d.long(ContactsContract.Data.CONTACT_ID) ?: return@query
            val acc = byId.getOrPut(id) { Acc() }
            val v = d.str(ContactsContract.Data.DATA1)
            when (d.str(ContactsContract.Data.MIMETYPE)) {
                ContactsContract.CommonDataKinds.Phone.CONTENT_ITEM_TYPE -> acc.numbers += v
                ContactsContract.CommonDataKinds.Email.CONTENT_ITEM_TYPE -> acc.emails += v
                ContactsContract.CommonDataKinds.Organization.CONTENT_ITEM_TYPE -> acc.org = acc.org ?: v
            }
            acc.name = acc.name ?: d.str(ContactsContract.Data.DISPLAY_NAME)
            acc.accounts += d.str(ContactsContract.RawContacts.ACCOUNT_TYPE)
            acc.times = acc.times ?: d.long(ContactsContract.Data.TIMES_CONTACTED)
            acc.last = acc.last ?: d.long(ContactsContract.Data.LAST_TIME_CONTACTED)
            acc.starred = acc.starred ?: d.long(ContactsContract.Data.STARRED)
        }
        for ((id, a) in byId) out.write("contact") {
            put("id", id)
            put("name", a.name)
            put("numbers", jsonArray(a.numbers))
            put("emails", jsonArray(a.emails))
            put("organisation", a.org)
            put("account_types", jsonArray(a.accounts))
            put("times_contacted", a.times)
            put("last_contacted", a.last)
            put("starred", a.starred)
        }
        return byId.size
    }

    private fun calendar(): Int = query(CalendarContract.Events.CONTENT_URI) { c ->
        val id = c.long("_id")
        val attendees = mutableListOf<String?>()
        if (id != null) query(CalendarContract.Attendees.CONTENT_URI, "${CalendarContract.Attendees.EVENT_ID} = ?", arrayOf(id.toString()), required = false) { a ->
            attendees += a.str(CalendarContract.Attendees.ATTENDEE_EMAIL) ?: a.str(CalendarContract.Attendees.ATTENDEE_NAME)
        }
        out.write("calendar") {
            put("id", id)
            put("title", c.str(CalendarContract.Events.TITLE))
            put("dtstart", c.long(CalendarContract.Events.DTSTART))
            put("dtend", c.long(CalendarContract.Events.DTEND))
            put("all_day", c.long(CalendarContract.Events.ALL_DAY))
            put("location", c.str(CalendarContract.Events.EVENT_LOCATION))
            put("description", c.str(CalendarContract.Events.DESCRIPTION))
            put("organizer", c.str(CalendarContract.Events.ORGANIZER))
            put("attendees", jsonArray(attendees))
            put("account_name", c.str(CalendarContract.Events.ACCOUNT_NAME))
            put("account_type", c.str(CalendarContract.Events.ACCOUNT_TYPE))
            put("deleted", c.long(CalendarContract.Events.DELETED))
        }
    }

    // ---- apps and usage --------------------------------------------------------------------------

    @Suppress("DEPRECATION")
    private fun apps(): Int {
        val pm = ctx.packageManager
        val launchable = pm.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0)
            .map { it.activityInfo.packageName }.toSet()
        val packages: List<PackageInfo> = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        for (p in packages) {
            val ai = p.applicationInfo
            val granted = mutableListOf<String?>()
            p.requestedPermissions?.forEachIndexed { i, perm ->
                if ((p.requestedPermissionsFlags?.getOrNull(i) ?: 0) and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0) granted += perm
            }
            val installer = try {
                if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(p.packageName).installingPackageName
                else pm.getInstallerPackageName(p.packageName)
            } catch (_: Exception) { null }
            out.write("app") {
                put("package", p.packageName)
                put("label", ai?.let { pm.getApplicationLabel(it).toString() })
                put("version_name", p.versionName)
                put("version_code", if (Build.VERSION.SDK_INT >= 28) p.longVersionCode else p.versionCode.toLong())
                put("first_install", p.firstInstallTime)
                put("last_update", p.lastUpdateTime)
                put("installer", installer)
                put("system", ai != null && ai.flags and ApplicationInfo.FLAG_SYSTEM != 0)
                put("updated_system", ai != null && ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP != 0)
                put("launcher", p.packageName in launchable)
                put("enabled", ai?.enabled ?: false)
                put("granted_permissions", jsonArray(granted))
                put("requested_permissions", jsonArray(p.requestedPermissions?.toList() ?: emptyList()))
            }
        }
        return packages.size
    }

    /** Foreground slices, RESUMED → PAUSED per package, over everything the OS still keeps (~7-10 days). */
    private fun usage(): Int {
        val usm = ctx.getSystemService(UsageStatsManager::class.java) ?: return 0
        val events = usm.queryEvents(0, System.currentTimeMillis())
        val open = hashMapOf<String, Long>()
        val e = UsageEvents.Event()
        var n = 0
        fun close(pkg: String, begin: Long, end: Long?, reason: String) {
            out.write("usage") { put("package", pkg); put("begin", begin); put("end", end); put("end_reason", reason) }
            n++
        }
        // Event codes as literals: 16, 23 and 26 exist from Android 9/10; older phones simply never emit them.
        while (events.hasNextEvent()) {
            events.getNextEvent(e)
            when (e.eventType) {
                1 -> open.putIfAbsent(e.packageName, e.timeStamp)                                     // ACTIVITY_RESUMED
                2 -> open.remove(e.packageName)?.let { close(e.packageName, it, e.timeStamp, "paused") }  // ACTIVITY_PAUSED
                23 -> open.remove(e.packageName)?.let { close(e.packageName, it, e.timeStamp, "stopped") } // ACTIVITY_STOPPED
                16, 26 -> {                                                                             // SCREEN_NON_INTERACTIVE, DEVICE_SHUTDOWN
                    val why = if (e.eventType == 16) "screen_off" else "shutdown"
                    for ((pkg, begin) in open) close(pkg, begin, e.timeStamp, why)
                    open.clear()
                }
            }
        }
        for ((pkg, begin) in open) close(pkg, begin, null, "open")
        return n
    }

    // ---- media, bluetooth, accounts --------------------------------------------------------------

    private fun media(): Int {
        var n = 0
        // Android 11+: the default query hides trashed items; MATCH_INCLUDE (1) returns them too (literal key: the constant is public only from API 31).
        val extras = if (Build.VERSION.SDK_INT >= 30) Bundle().apply { putInt("android:query-arg-match-trashed", 1) } else null
        for (uri in listOf(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, MediaStore.Video.Media.EXTERNAL_CONTENT_URI)) {
            n += query(uri, extras = extras) { c ->
                out.write("media") {
                    put("id", c.long("_id"))
                    put("path", c.str(MediaStore.MediaColumns.DATA) ?: c.str(MediaStore.MediaColumns.RELATIVE_PATH))
                    put("name", c.str(MediaStore.MediaColumns.DISPLAY_NAME))
                    put("size", c.long(MediaStore.MediaColumns.SIZE))
                    put("mime", c.str(MediaStore.MediaColumns.MIME_TYPE))
                    put("taken", c.long(MediaStore.MediaColumns.DATE_TAKEN))
                    put("modified_s", c.long(MediaStore.MediaColumns.DATE_MODIFIED))
                    put("width", c.long(MediaStore.MediaColumns.WIDTH))
                    put("height", c.long(MediaStore.MediaColumns.HEIGHT))
                    put("bucket", c.str(MediaStore.MediaColumns.BUCKET_DISPLAY_NAME))
                    put("trashed", c.long("is_trashed"))
                    put("expires_s", c.long("date_expires")) // trash time + 30 days; the host derives the deletion time
                    put("favorite", c.long("is_favorite"))
                }
            }
        }
        return n
    }

    @SuppressLint("MissingPermission")
    private fun bluetooth(): Int {
        val adapter = ctx.getSystemService(BluetoothManager::class.java)?.adapter ?: return 0
        val bonded = adapter.bondedDevices ?: return 0
        for (d in bonded) out.write("bluetooth") {
            put("name", d.name)
            put("address", d.address)
            put("type", d.type)
            put("bond_state", d.bondState)
        }
        return bonded.size
    }

    private fun accounts(): Int {
        val accounts = AccountManager.get(ctx).accounts
        for (a in accounts) out.write("account") { put("name", a.name); put("type", a.type) }
        return accounts.size
    }

    // ---- helpers ---------------------------------------------------------------------------------

    /**
     * Iterates a provider read-only; returns the row count. A SecurityException propagates to the reader's `error`
     * record. A NULL cursor (the provider refused or does not exist on this OEM build) also throws, so the reader
     * reports `error` and the host runs its ADB fallback — it must never look like an empty provider (`done`, 0).
     * Nested look-ups (an MMS's parts, an event's attendees) pass `required = false`: a missing sub-table leaves
     * that one row incomplete rather than failing the whole artifact.
     */
    private fun query(uri: Uri, selection: String? = null, args: Array<String>? = null, required: Boolean = true, extras: Bundle? = null, row: (Cursor) -> Unit): Int {
        val cursor = (if (extras != null) resolver.query(uri, null, extras, null) else resolver.query(uri, null, selection, args, null))
            ?: if (required) throw IllegalStateException("the provider returned no cursor for $uri") else return 0
        var n = 0
        cursor.use { c ->
            while (c.moveToNext()) {
                row(c)
                n++
            }
        }
        return n
    }

    /** SHA-256 and length of a provider stream, read once, kept only in memory. */
    private fun hash(uri: Uri): Pair<String, Long>? = try {
        resolver.openInputStream(uri)?.use { input ->
            val md = MessageDigest.getInstance("SHA-256")
            val buf = ByteArray(64 * 1024)
            var total = 0L
            while (true) {
                val r = input.read(buf)
                if (r < 0) break
                md.update(buf, 0, r)
                total += r
            }
            md.digest().joinToString("") { "%02x".format(it) } to total
        }
    } catch (_: Exception) { null }
}

private fun Cursor.idx(name: String): Int = getColumnIndex(name)
private fun Cursor.str(name: String): String? = idx(name).let { if (it < 0 || isNull(it)) null else getString(it) }
private fun Cursor.long(name: String): Long? = idx(name).let { if (it < 0 || isNull(it)) null else getLong(it) }
