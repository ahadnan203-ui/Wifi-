package com.example.wifiguard

import android.Manifest
import android.annotation.SuppressLint
import android.app.*
import android.content.*
import android.content.pm.PackageManager
import android.net.*
import android.net.wifi.WifiManager
import android.os.*
import android.webkit.*
import org.json.*
import java.net.*
import java.nio.*
import java.text.SimpleDateFormat
import java.util.*
import java.util.concurrent.*

class MainActivity : Activity() {
    private lateinit var webView: WebView

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        webView = WebView(this).apply {
            setBackgroundColor(0xFF060A14.toInt())
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            addJavascriptInterface(WifiBridge(this@MainActivity, this), "AndroidBridge")
            loadUrl("file:///android_asset/index.html")
        }
        setContentView(webView)
        val perms = mutableListOf(Manifest.permission.ACCESS_FINE_LOCATION)
        if (Build.VERSION.SDK_INT >= 33) perms.add(Manifest.permission.POST_NOTIFICATIONS)
        val need = perms.filter { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
        if (need.isNotEmpty()) requestPermissions(need.toTypedArray(), 101)
    }
}

class WifiBridge(private val ctx: Context, private val web: WebView) {
    private val prefs = ctx.getSharedPreferences("wg_prefs", Context.MODE_PRIVATE)
    private val pool = Executors.newFixedThreadPool(48)
    private var prevOnline: MutableMap<String, String>? = null
    private var baseRx = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
    private var baseTx = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
    private var lastRx = baseRx; private var lastTx = baseTx; private var lastTs = System.currentTimeMillis()

    private fun intToIp(i: Int): String {
        val b = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(i).array()
        return b.joinToString(".") { (it.toInt() and 0xFF).toString() }
    }

    private fun fmtDur(sec: Long): String {
        val s = sec.coerceAtLeast(0)
        val h = s / 3600; val m = (s % 3600) / 60; val r = s % 60
        return when { h > 0 -> "${h}h ${m}m"; m > 0 -> "${m}m ${r}s"; else -> "${r}s" }
    }

    private fun pushNotif(msg: String) {
        val nm = ctx.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val ch = "wg_alerts"
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(NotificationChannel(ch, "WiFi Alerts", NotificationManager.IMPORTANCE_DEFAULT))
        }
        val b = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(ctx, ch) else Notification.Builder(ctx)
        b.setContentTitle("WiFi Guard Max").setContentText(msg).setSmallIcon(android.R.drawable.ic_dialog_info).setAutoCancel(true)
        nm.notify((System.currentTimeMillis() % 9999).toInt(), b.build())
    }

    @JavascriptInterface
    fun startScan() {
        Executors.newSingleThreadExecutor().execute {
            val now = System.currentTimeMillis()
            val wm = ctx.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
            @Suppress("DEPRECATION") val dhcp = wm.dhcpInfo
            @Suppress("DEPRECATION") val rawSsid = wm.connectionInfo?.ssid?.replace("\"", "") ?: "Wi-Fi"
            val ssid = if (rawSsid == "<unknown ssid>") "Connected Wi-Fi" else rawSsid
            val lip = intToIp(dhcp.ipAddress); val gw = intToIp(dhcp.gateway)
            val prefix = lip.substringBeforeLast(".")
            val names = JSONObject(prefs.getString("names", "{}") ?: "{}")
            val trusted = JSONObject(prefs.getString("trusted", "{}") ?: "{}")
            val sessions = JSONObject(prefs.getString("sessions", "{}") ?: "{}")
            val history = JSONObject(prefs.getString("history", "{}") ?: "{}")
            val events = JSONArray(prefs.getString("events", "[]") ?: "[]")

            val futures = (1..254).map { h ->
                pool.submit(Callable<JSONObject?> {
                    val ip = "$prefix.$h"
                    val isMe = ip == lip; val isGw = ip == gw
                    if (lip == "0.0.0.0") return@Callable null
                    val t0 = System.currentTimeMillis()
                    var ok = isMe
                    if (!ok) {
                        ok = runCatching { InetAddress.getByName(ip).isReachable(280) }.getOrDefault(false)
                    }
                    if (!ok) {
                        for (p in intArrayOf(80, 443, 53, 8080)) {
                            ok = runCatching { Socket().use { it.connect(InetSocketAddress(ip, p), 180) }; true }.getOrDefault(false)
                            if (ok) break
                        }
                    }
                    if (!ok) return@Callable null
                    val lat = if (isMe) 0L else (System.currentTimeMillis() - t0).coerceAtLeast(1L)
                    val host = runCatching { InetAddress.getByName(ip).canonicalHostName }.getOrDefault(ip)
                        .takeIf { it.isNotBlank() && it != ip }
                        ?: when { isGw -> "Wi-Fi Router"; isMe -> "${Build.MANUFACTURER} ${Build.MODEL}"; else -> "Connected Device" }
                    JSONObject().apply {
                        put("ip", ip); put("rawName", host); put("latency", lat)
                        put("isGateway", isGw); put("isThisDevice", isMe)
                    }
                })
            }

            val arr = JSONArray(); val onlineMap = mutableMapOf<String, String>()
            val tf = SimpleDateFormat("hh:mm a", Locale.getDefault())
            val found = futures.mapNotNull { runCatching { it.get() }.getOrNull() }
                .sortedWith(compareByDescending<JSONObject> { it.getBoolean("isGateway") }
                    .thenByDescending { it.getBoolean("isThisDevice") }
                    .thenBy { it.getString("ip").substringAfterLast(".").toIntOrNull() ?: 999 })

            for (d in found) {
                val ip = d.getString("ip")
                val sObj = sessions.optJSONObject(ip)?.takeIf { now - it.optLong("last", 0) <= 90_000L }
                    ?: JSONObject().put("first", now)
                sObj.put("last", now); sessions.put(ip, sObj)
                val cName = names.optString(ip, "")
                val disp = cName.ifBlank { d.getString("rawName") }
                val isTr = if (trusted.has(ip)) trusted.getBoolean(ip) else (d.getBoolean("isGateway") || d.getBoolean("isThisDevice"))
                val type = when {
                    d.getBoolean("isGateway") -> "ROUTER"
                    disp.lowercase().let { it.contains("phone") || it.contains("galaxy") || it.contains("redmi") || it.contains("vivo") || it.contains("oppo") } -> "PHONE"
                    disp.lowercase().let { it.contains("pc") || it.contains("laptop") || it.contains("mac") } -> "COMPUTER"
                    disp.lowercase().contains("tv") -> "TV"
                    else -> "OTHER"
                }
                d.put("key", ip); d.put("mac", if (d.getBoolean("isThisDevice")) "This Device" else "Android Protected")
                d.put("vendor", if (d.getBoolean("isGateway")) "Gateway" else if (d.getBoolean("isThisDevice")) Build.MANUFACTURER else "Local Device")
                d.put("customName", cName); d.put("displayName", disp); d.put("type", type); d.put("trusted", isTr)
                d.put("duration", fmtDur((now - sObj.getLong("first")) / 1000))
                d.put("firstSeenStr", tf.format(Date(sObj.getLong("first"))))
                onlineMap[ip] = disp
                history.put(ip, JSONObject().put("ip", ip).put("displayName", disp).put("type", type).put("last", now).put("lastSeenStr", tf.format(Date(now))))
                arr.put(d)
            }

            val newAlerts = JSONArray()
            val tSec = SimpleDateFormat("hh:mm:ss a", Locale.getDefault()).format(Date(now))
            prevOnline?.let { prev ->
                onlineMap.forEach { (k, v) -> if (!prev.containsKey(k)) { events.put(0, JSONObject().put("kind", "JOIN").put("name", v).put("time", tSec)); newAlerts.put("Joined: $v") } }
                prev.forEach { (k, v) -> if (!onlineMap.containsKey(k)) { events.put(0, JSONObject().put("kind", "LEFT").put("name", v).put("time", tSec)); newAlerts.put("Left: $v") } }
            }
            if (newAlerts.length() > 0) pushNotif(newAlerts.getString(0))
            prevOnline = onlineMap

            val offArr = JSONArray()
            history.keys().forEach { k ->
                if (!onlineMap.containsKey(k)) {
                    val h = history.getJSONObject(k)
                    h.put("ago", fmtDur((now - h.optLong("last", now)) / 1000) + " ago")
                    offArr.put(h)
                }
            }

            prefs.edit().putString("sessions", sessions.toString()).putString("history", history.toString()).putString("events", events.toString()).apply()

            val dt = ((now - lastTs).coerceAtLeast(500L)) / 1000.0
            val curRx = TrafficStats.getTotalRxBytes().coerceAtLeast(0L); val curTx = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
            val dKbps = (((curRx - lastRx) / 1024.0) / dt).coerceAtLeast(0.0)
            val uKbps = (((curTx - lastTx) / 1024.0) / dt).coerceAtLeast(0.0)
            val sMb = ((curRx - baseRx) + (curTx - baseTx)) / (1024.0 * 1024.0)
            lastRx = curRx; lastTx = curTx; lastTs = now

            val out = JSONObject().apply {
                put("ssid", ssid); put("localIp", lip); put("gatewayIp", gw); put("scannedAt", tSec)
                put("devices", arr); put("offline", offArr); put("events", events); put("newAlerts", newAlerts)
                put("vault", JSONObject(prefs.getString("vault", "{}") ?: "{}"))
                put("traffic", JSONObject().put("downKbps", String.format("%.1f", dKbps)).put("upKbps", String.format("%.1f", uKbps)).put("sessionMb", String.format("%.2f", sMb)))
            }
            web.post { web.evaluateJavascript("window.onScanResult($out)", null) }
        }
    }

    @JavascriptInterface
    fun scanPorts(ip: String) {
        pool.execute {
            val ports = mapOf(21 to "FTP", 22 to "SSH", 23 to "Telnet", 53 to "DNS", 80 to "HTTP", 443 to "HTTPS", 445 to "SMB", 554 to "RTSP Cam", 8080 to "WebAdmin")
            val res = JSONArray()
            ports.forEach { (p, name) ->
                if (runCatching { Socket().use { it.connect(InetSocketAddress(ip, p), 250) }; true }.getOrDefault(false)) {
                    res.put(JSONObject().put("port", p).put("service", name))
                }
            }
            web.post { web.evaluateJavascript("window.onPortResult($res)", null) }
        }
    }

    @JavascriptInterface
    fun saveDevice(key: String, name: String, trustedVal: Int) {
        val names = JSONObject(prefs.getString("names", "{}") ?: "{}")
        val tr = JSONObject(prefs.getString("trusted", "{}") ?: "{}")
        if (name.isNotBlank()) names.put(key, name)
        if (trustedVal >= 0) tr.put(key, trustedVal == 1)
        prefs.edit().putString("names", names.toString()).putString("trusted", tr.toString()).apply()
        startScan()
    }

    @JavascriptInterface
    fun saveVault(wName: String, wPass: String, aUser: String, aPass: String) {
        val v = JSONObject().put("wifiName", wName).put("wifiPass", wPass).put("adminUser", aUser).put("adminPass", aPass)
        prefs.edit().putString("vault", v.toString()).apply()
    }

    @JavascriptInterface
    fun openUrl(url: String) {
        runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
    }
}
