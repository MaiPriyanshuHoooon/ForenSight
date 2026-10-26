package app.forensight.collector

import org.json.JSONArray
import org.json.JSONObject
import java.io.Writer

/** One JSON object per line, each with its type in `t` (PROTOCOL.md). Null values are simply omitted. */
class Ndjson(private val writer: Writer) {

    fun write(type: String, body: JSONObject.() -> Unit) {
        val o = JSONObject()
        o.put("t", type)
        o.body()
        writer.write(o.toString())
        writer.write("\n")
    }

    fun flush() = writer.flush()
}

/** A JSON array from strings, skipping nulls and blanks. */
fun jsonArray(values: Iterable<String?>): JSONArray {
    val a = JSONArray()
    values.filterNotNull().filter { it.isNotBlank() }.distinct().forEach { a.put(it) }
    return a
}
