package com.example.wifiguard

import android.Manifest
import android.annotation.SuppressLint
import android.app.*
import android.content.*
import android.content.pm.*
import android.net.*
import android.net.wifi.WifiManager
import android.os.*
import android.util.Base64
import android.webkit.*
import org.json.*
import java.net.*
import java.nio.*
import java.text.SimpleDateFormat
import java.util.*
import java.util.concurrent.*

object WifiEngine {
    private val pool = Executors.newFixedThreadPool(32)
    private var prevOnline: MutableMap<String, String>? = null
    private var baseRx = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
    private var baseTx = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
    private var lastRx = baseRx; private var lastTx = baseTx; private var lastTs = System.currentTimeMillis()
    @Volatile var lastResult: JSONObject? = null

    private fun intToIp(i: Int): String {
        val b = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(i).array()
        return b.joinToString(".") { (it.toInt() and 0xFF).toString() }
    }

    private fun fmtDur(sec: Long): String {
        val s = sec.coerceAtLeast(0); val h = s / 3600; val m = (s % 3600) / 60; val r = s % 60
        return when { h > 0 -> "${h}h ${m}m"; m > 0 -> "${m}m ${r}s"; else -> "${r}s" }
    }

    fun pushAlert(ctx: Context, title: String, msg: String) {
        val nm = ctx.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val ch = "wg_alerts_v3"
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(NotificationChannel(ch, "WiFi Join/Leave Alerts", NotificationManager.IMPORTANCE_HIGH))
        }
        val b = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(ctx, ch) else Notification.Builder(ctx)
        b.setContentTitle(title).setContentText(msg).setSmallIcon(android.R.drawable.ic_dialog_info).setAutoCancel(true)
        nm.notify((System.currentTimeMillis() % 9999).toInt() + 10, b.build())
    }

    private fun fetchFromNetisRouter(gw: String, adminPass: String): Pair<String, List<JSONObject>> {
        if (gw == "0.0.0.0") return "NO_GW" to emptyList()
        return try {
            val b64Pass = if (adminPass.isEmpty()) "" else Base64.encodeToString(adminPass.toByteArray(), Base64.NO_WRAP)
            val c1 = (URL("http://$gw/cgi-bin/login.cgi").openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"; doOutput = true; connectTimeout = 2500; readTimeout = 2500
                setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
            }
            c1.outputStream.use { it.write("password=${URLEncoder.encode(b64Pass, "UTF-8")}".toByteArray()) }
            val cookies = c1.headerFields["Set-Cookie"]?.joinToString("; ") { it.substringBefore(";") } ?: ""
            val loginResp = c1.inputStream.bufferedReader().readText()
            c1.disconnect()
            if (!loginResp.contains("SUCCESS")) return "AUTH_FAIL" to emptyList()

            val c2 = (URL("http://$gw/cgi-bin/skk_get.cgi").openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"; doOutput = true; connectTimeout = 3000; readTimeout = 3000
                setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
                if (cookies.isNotBlank()) setRequestProperty("Cookie", cookies)
            }
            c2.outputStream.use { it.write("mode_name=skk_get&wl_link=0&app=routerState".toByteArray()) }
            val raw = c2.inputStream.bufferedReader().readText().trim()
            c2.disconnect()

            val json = JSONObject(raw)
            val arpList = json.optJSONArray("arpList") ?: return "OK" to emptyList()
            val out = mutableListOf<JSONObject>()
            for (i in 0 until arpList.length()) {
                val item = arpList.getJSONObject(i)
                val ip = item.optString("arp_ip", "")
                val mac = item.optString("arp_mac", "").uppercase()
                val b64Host = item.optString("arp_host_name", "")
                val name = if (b64Host.isBlank() || b64Host == "Kg==") "Connected Device"
                else runCatching { String(Base64.decode(b64Host, Base64.DEFAULT)).trim() }.getOrDefault("Connected Device").ifBlank { "Connected Device" }
                if (ip.isNotBlank()) {
                    out.add(JSONObject().put("ip", ip).put("mac", mac).put("rawName", name).put("latency", 4L).put("isGateway", false).put("isThisDevice", false))
                }
            }
            "OK" to out
        } catch (_: Exception) {
            "ERR" to emptyList()
        }
    }

    fun rebuildInstant(ctx: Context): JSONObject {
        val prev = lastResult ?: return scan(ctx, false)
        val prefs = ctx.getSharedPreferences("wg_prefs", Context.MODE_PRIVATE)
        val names = JSONObject(prefs.getString("names", "{}") ?: "{}")
        val trusted = JSONObject(prefs.getString("trusted", "{}") ?: "{}")
        val arr = prev.optJSONArray("devices") ?: JSONArray()
        for (i in 0 until arr.length()) {
            val d = arr.getJSONObject(i); val key = d.getString("key")
            val cName = names.optString(key, "")
            d.put("customName", cName); d.put("displayName", cName.ifBlank { d.getString("rawName") })
            if (trusted.has(key)) d.put("trusted", trusted.getBoolean(key))
        }
        prev.put("bgActive", prefs.getBoolean("bgActive", false))
        prev.put("vault", JSONObject(prefs.getString("vault", "{}") ?: "{}"))
        lastResult = prev; return prev
    }

    @Synchronized
    fun scan(ctx: Context, sendNotif: Boolean): JSONObject {
        val now = System.currentTimeMillis()
        val prefs = ctx.getSharedPreferences("wg_prefs", Context.MODE_PRIVATE)
        val wm = ctx.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
        @Suppress("DEPRECATION") val dhcp = wm.dhcpInfo
        @Suppress("DEPRECATION") val info = wm.connectionInfo
        @Suppress("DEPRECATION") val rawSsid = info?.ssid?.replace("\"", "") ?: "Wi-Fi"
        val ssid = if (rawSsid == "<unknown ssid>") "Connected Wi-Fi" else rawSsid
        val linkMbps = info?.linkSpeed ?: 0; val rssi = info?.rssi ?: -65
        val sigPct = ((rssi + 100) * 2).coerceIn(0, 100)
        val lip = intToIp(dhcp.ipAddress); val gw = intToIp(dhcp.gateway)

        val names = JSONObject(prefs.getString("names", "{}") ?: "{}")
        val trusted = JSONObject(prefs.getString("trusted", "{}") ?: "{}")
        val sessions = JSONObject(prefs.getString("sessions", "{}") ?: "{}")
        val history = JSONObject(prefs.getString("history", "{}") ?: "{}")
        val events = JSONArray(prefs.getString("events", "[]") ?: "[]")
        val vault = JSONObject(prefs.getString("vault", "{}") ?: "{}")
        val adminPass = vault.optString("adminPass", "")

        val (routerStatus, routerDevices) = fetchFromNetisRouter(gw, adminPass)
        val found = mutableListOf<JSONObject>()

        if (gw != "0.0.0.0") {
            found.add(JSONObject().put("ip", gw).put("mac", "Router").put("rawName", "Netis Wi-Fi Router").put("latency", 2L).put("isGateway", true).put("isThisDevice", false))
        }
        for (rd in routerDevices) {
            val ip = rd.getString("ip")
            if (ip == gw) continue
            if (ip == lip) {
                rd.put("isThisDevice", true); rd.put("latency", 0L)
                if (rd.getString("rawName") == "Connected Device") rd.put("rawName", "${Build.MANUFACTURER}${Build.MODEL}")
            }
            found.add(rd)
        }
        if (lip != "0.0.0.0" && found.none { it.getString("ip") == lip }) {
            found.add(JSONObject().put("ip", lip).put("mac", "This Device").put("rawName", "${Build.MANUFACTURER}${Build.MODEL}").put("latency", 0L).put("isGateway", false).put("isThisDevice", true))
        }

        val sorted = found.sortedWith(compareByDescending<JSONObject> { it.getBoolean("isGateway") }
            .thenByDescending { it.getBoolean("isThisDevice") }
            .thenBy { it.getString("ip").substringAfterLast(".").toIntOrNull() ?: 999 })

        val arr = JSONArray(); val onlineMap = mutableMapOf<String, String>()
        val tf = SimpleDateFormat("hh:mm a", Locale.getDefault())

        for (d in sorted) {
            val ip = d.getString("ip"); val mac = d.getString("mac")
            val key = if (mac.contains(":")) mac else ip
            val sObj = sessions.optJSONObject(key)?.takeIf { now - it.optLong("last", 0) <= 120_000L } ?: JSONObject().put("first", now)
            sObj.put("last", now); sessions.put(key, sObj)
            val cName = names.optString(key, "").ifBlank { names.optString(ip, "") }
            val disp = cName.ifBlank { d.getString("rawName") }
            val isTr = if (trusted.has(key)) trusted.getBoolean(key) else (d.getBoolean("isGateway") || d.getBoolean("isThisDevice"))
            val type = when {
                d.getBoolean("isGateway") -> "ROUTER"
                disp.lowercase().let { it.contains("phone") || it.contains("galaxy") || it.contains("redmi") || it.contains("vivo") || it.contains("oppo") || it.contains("iphone") } -> "PHONE"
                disp.lowercase().let { it.contains("pc") || it.contains("laptop") || it.contains("mac") } -> "COMPUTER"
                disp.lowercase().contains("tv") -> "TV"
                else -> "OTHER"
            }
            d.put("key", key); d.put("customName", cName); d.put("displayName", disp); d.put("type", type)
            d.put("trusted", isTr); d.put("quality", mac.takeIf { it.contains(":") } ?: "Online")
            d.put("duration", fmtDur((now - sObj.getLong("first")) / 1000))
            d.put("firstSeenStr", tf.format(Date(sObj.getLong("first"))))
            onlineMap[key] = disp
            history.put(key, JSONObject().put("ip", ip).put("mac", mac).put("displayName", disp).put("type", type).put("last", now).put("lastSeenStr", tf.format(Date(now))))
            arr.put(d)
        }

        val tSec = SimpleDateFormat("hh:mm:ss a", Locale.getDefault()).format(Date(now))
        prevOnline?.let { prev ->
            onlineMap.forEach { (k, v) ->
                if (!prev.containsKey(k)) {
                    events.put(0, JSONObject().put("kind", "JOIN").put("name", v).put("time", tSec))
                    if (sendNotif) pushAlert(ctx, "New Device Connected", "$v joined your Wi-Fi")
                }
            }
            prev.forEach { (k, v) ->
                if (!onlineMap.containsKey(k)) {
                    events.put(0, JSONObject().put("kind", "LEFT").put("name", v).put("time", tSec))
                    if (sendNotif) pushAlert(ctx, "Device Disconnected", "$v left your Wi-Fi")
                }
            }
        }
        prevOnline = onlineMap

        val offArr = JSONArray()
        history.keys().forEach { k ->
            if (!onlineMap.containsKey(k)) {
                val h = history.getJSONObject(k); h.put("ago", fmtDur((now - h.optLong("last", now)) / 1000) + " ago"); offArr.put(h)
            }
        }
        prefs.edit().putString("sessions", sessions.toString()).putString("history", history.toString()).putString("events", events.toString()).apply()

        val dt = ((now - lastTs).coerceAtLeast(500L)) / 1000.0
        val curRx = TrafficStats.getTotalRxBytes().coerceAtLeast(0L); val curTx = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
        val dKbps = (((curRx - lastRx) / 1024.0) / dt).coerceAtLeast(0.0)
        val uKbps = (((curTx - lastTx) / 1024.0) / dt).coerceAtLeast(0.0)
        val sMb = ((curRx - baseRx) + (curTx - baseTx).coerceAtLeast(0L)) / (1024.0 * 1024.0)
        lastRx = curRx; lastTx = curTx; lastTs = now

        val out = JSONObject().apply {
            put("ssid", ssid); put("localIp", lip); put("gatewayIp", gw); put("scannedAt", tSec)
            put("routerStatus", routerStatus); put("linkMbps", linkMbps); put("rssi", rssi); put("sigPct", sigPct)
            put("bgActive", prefs.getBoolean("bgActive", false))
            put("devices", arr); put("offline", offArr); put("events", events); put("vault", vault)
            put("traffic", JSONObject().put("downKbps", String.format("%.1f", dKbps)).put("upKbps", String.format("%.1f", uKbps)).put("sessionMb", String.format("%.2f", sMb)))
        }
        lastResult = out; return out
    }
}

class GuardService : Service() {
    private var exec: ScheduledExecutorService? = null
    override fun onBind(intent: Intent?): IBinder? = null
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val ch = "wg_bg_service"
        if (Build.VERSION.SDK_INT >= 26) nm.createNotificationChannel(NotificationChannel(ch, "Background Wi-Fi Guard", NotificationManager.IMPORTANCE_LOW))
        val b = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, ch) else Notification.Builder(this)
        val notif = b.setContentTitle("WiFi Guard Ultimate Active").setContentText("Monitoring router connections").setSmallIcon(android.R.drawable.ic_dialog_info).build()
        if (Build.VERSION.SDK_INT >= 34) startForeground(1, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC) else startForeground(1, notif)
        if (exec == null) {
            exec = Executors.newSingleThreadScheduledExecutor().apply {
                scheduleWithFixedDelay({ runCatching { WifiEngine.scan(applicationContext, true) } }, 4, 15, TimeUnit.SECONDS)
            }
        }
        return START_STICKY
    }
    override fun onDestroy() { exec?.shutdownNow(); exec = null; super.onDestroy() }
}

class MainActivity : Activity() {
    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val web = WebView(this).apply {
            setBackgroundColor(0xFF060A14.toInt()); settings.javaScriptEnabled = true; settings.domStorageEnabled = true
            addJavascriptInterface(WifiBridge(this@MainActivity, this), "AndroidBridge")
            loadUrl("file:///android_asset/index.html")
        }
        setContentView(web)
        val perms = mutableListOf(Manifest.permission.ACCESS_FINE_LOCATION)
        if (Build.VERSION.SDK_INT >= 33) perms.add(Manifest.permission.POST_NOTIFICATIONS)
        val need = perms.filter { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
        if (need.isNotEmpty()) requestPermissions(need.toTypedArray(), 101)
    }
}

class WifiBridge(private val ctx: Context, private val web: WebView) {
    private val prefs = ctx.getSharedPreferences("wg_prefs", Context.MODE_PRIVATE)
    private val exec = Executors.newCachedThreadPool()

    @JavascriptInterface fun startScan() { exec.execute { val out = WifiEngine.scan(ctx, true); web.post { web.evaluateJavascript("window.onScanResult($out)", null) } } }
    @JavascriptInterface fun testAlert() { WifiEngine.pushAlert(ctx, "Test Alert Working!", "WiFi Guard notifications are active.") }

    @JavascriptInterface fun runSpeedTest() {
        exec.execute {
            var mbps = 0.0; var pingMs = 0L
            runCatching {
                val p0 = System.currentTimeMillis()
                (URL("https://www.google.com/generate_204").openConnection() as HttpURLConnection).apply { connectTimeout = 3000; readTimeout = 3000; responseCode }.disconnect()
                pingMs = (System.currentTimeMillis() - p0).coerceAtLeast(1L)
                val conn = (URL("https://speed.cloudflare.com/__down?bytes=1500000").openConnection() as HttpURLConnection).apply { connectTimeout = 4000; readTimeout = 6000 }
                val d0 = System.currentTimeMillis(); val buf = ByteArray(8192); var total = 0L
                conn.inputStream.use { inp -> while (true) { val n = inp.read(buf); if (n <= 0) break; total += n } }; conn.disconnect()
                mbps = (total * 8.0) / (((System.currentTimeMillis() - d0).coerceAtLeast(100L) / 1000.0) * 1_000_000.0)
            }
            val res = JSONObject().put("mbps", String.format("%.1f", mbps)).put("ping", pingMs)
            web.post { web.evaluateJavascript("window.onSpeedResult($res)", null) }
        }
    }

    @JavascriptInterface fun toggleBg(enable: Boolean) {
        prefs.edit().putBoolean("bgActive", enable).apply()
        val intent = Intent(ctx, GuardService::class.java)
        if (enable) { if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(intent) else ctx.startService(intent) } else ctx.stopService(intent)
        val out = WifiEngine.rebuildInstant(ctx); web.post { web.evaluateJavascript("window.onScanResult($out)", null) }
    }

    @JavascriptInterface fun scanPorts(ip: String) {
        exec.execute {
            val ports = mapOf(21 to "FTP", 22 to "SSH", 53 to "DNS", 80 to "HTTP", 443 to "HTTPS", 445 to "SMB", 554 to "RTSP Cam", 8080 to "WebAdmin")
            val res = JSONArray()
            ports.forEach { (p, name) -> if (runCatching { Socket().use { it.connect(InetSocketAddress(ip, p), 240) }; true }.getOrDefault(false)) res.put(JSONObject().put("port", p).put("service", name)) }
            web.post { web.evaluateJavascript("window.onPortResult($res)", null) }
        }
    }

    @JavascriptInterface fun saveDevice(key: String, name: String, trustedVal: Int) {
        val names = JSONObject(prefs.getString("names", "{}") ?: "{}"); val tr = JSONObject(prefs.getString("trusted", "{}") ?: "{}")
        if (name.isNotBlank()) names.put(key, name); if (trustedVal >= 0) tr.put(key, trustedVal == 1)
        prefs.edit().putString("names", names.toString()).putString("trusted", tr.toString()).apply()
        val out = WifiEngine.rebuildInstant(ctx); web.post { web.evaluateJavascript("window.onScanResult($out)", null) }
    }

    @JavascriptInterface fun saveVault(wName: String, wPass: String, aUser: String, aPass: String) {
        prefs.edit().putString("vault", JSONObject().put("wifiName", wName).put("wifiPass", wPass).put("adminUser", aUser).put("adminPass", aPass).toString()).apply()
        startScan()
    }

    @JavascriptInterface fun openUrl(url: String) { runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) } }
}
