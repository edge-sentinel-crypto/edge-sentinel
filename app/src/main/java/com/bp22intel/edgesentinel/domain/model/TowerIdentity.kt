package com.bp22intel.edgesentinel.domain.model

import org.json.JSONObject

fun normalizeRadio(value: String): String = when (value.trim().uppercase()) {
    "GSM", "2G", "EDGE", "GPRS" -> "GSM"
    "WCDMA", "3G", "UMTS", "HSPA", "HSPA+" -> "UMTS"
    "4G", "LTE", "LTE_CA" -> "LTE"
    "5G", "NR", "NR_NSA", "NR_SA", "5G NR" -> "NR"
    "CDMA", "CDMA2000" -> "CDMA"
    else -> "UNKNOWN"
}

fun validCid(cid: Long) = cid in 0..0xfffffffffL && cid != Int.MAX_VALUE.toLong()

/** A CID alone is not a security principal. Never guess missing identity fields. */
data class TowerIdentity(val radio: String, val mcc: Int, val mnc: Int, val area: Int, val cid: Long) {
    val key get() = "cell:$radio:$mcc:$mnc:$area:$cid"
    val networkType get() = if (radio == "UMTS") "WCDMA" else radio

    companion object {
        fun from(details: JSONObject): TowerIdentity? {
            val radio = normalizeRadio(details.optString("radio", details.optString("networkType")))
            val mcc = details.optInt("mcc", -1)
            val mnc = details.optInt("mnc", -1)
            val area = details.optInt("lac", details.optInt("tac", -1))
            val cid = details.optLong("cellId", details.optLong("cid", -1))
            if (radio == "UNKNOWN" || mcc !in 1..999 || mnc !in 0..999 ||
                area !in 0 until Int.MAX_VALUE || !validCid(cid)) return null
            return TowerIdentity(radio, mcc, mnc, area, cid)
        }
    }
}

fun wifiKey(json: String): String? = runCatching {
    val details = JSONObject(json)
    details.optString("ssid").takeIf { it.isNotEmpty() && !details.isNull("ssid") }?.let { "ssid:$it" }
        ?: details.optString("bssid").takeIf { it.isNotEmpty() && !details.isNull("bssid") }?.let { "bssid:${it.uppercase()}" }
}.getOrNull()
