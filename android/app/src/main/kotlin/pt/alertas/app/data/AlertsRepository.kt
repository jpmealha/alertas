package pt.alertas.app.data

import android.content.Context
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import pt.alertas.app.model.AlertsResponse
import pt.alertas.app.model.DEFAULT_CATEGORIES
import pt.alertas.app.model.GeoLocation
import pt.alertas.app.model.SyncResult
import pt.alertas.app.model.ThreatAlert
import java.io.IOException
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.concurrent.TimeUnit

interface BackendPreferences {
    fun getBaseUrl(): String
    fun setBaseUrl(url: String)

    companion object {
        // 10.0.2.2 aponta para localhost no Emulador Android; 127.0.0.1 funciona via adb reverse num telemóvel físico
        const val EMULATOR_BASE_URL = "http://10.0.2.2:8000"
        const val USB_LOCALHOST_BASE_URL = "http://127.0.0.1:8000"
        const val DEFAULT_BASE_URL = EMULATOR_BASE_URL
        const val DEFAULT_PORT = 8000

        fun normalizeBackendUrl(raw: String): String {
            val trimmed = raw.trim().trimEnd('/')
            if (trimmed.isEmpty()) return trimmed

            val withScheme = if (trimmed.startsWith("http://", ignoreCase = true) ||
                trimmed.startsWith("https://", ignoreCase = true)
            ) {
                trimmed
            } else {
                "http://$trimmed"
            }

            val parsed = withScheme.toHttpUrlOrNull() ?: return withScheme
            val hasExplicitPort = Regex(":\\d+(/|$)").containsMatchIn(
                withScheme.substringAfter("://"),
            )
            // Se o utilizador escreveu apenas um IP (ex.: 192.168.1.141) sem porta, adiciona :8000
            if (!hasExplicitPort && parsed.scheme == "http" && isIpv4Literal(parsed.host)) {
                return parsed.newBuilder().port(DEFAULT_PORT).build().toString().trimEnd('/')
            }
            return parsed.toString().trimEnd('/')
        }

        fun isLocalNetworkUrl(url: String): Boolean {
            val host = normalizeBackendUrl(url).toHttpUrlOrNull()?.host ?: return false
            if (host.endsWith(".local", ignoreCase = true)) return true
            if (host.startsWith("192.168.") || host.startsWith("10.")) return true
            if (host.startsWith("172.")) {
                val second = host.split(".").getOrNull(1)?.toIntOrNull() ?: return false
                return second in 16..31
            }
            return false
        }

        private fun isIpv4Literal(host: String): Boolean {
            val parts = host.split(".")
            if (parts.size != 4) return false
            return parts.all { part -> part.toIntOrNull()?.let { it in 0..255 } == true }
        }

        fun recommendedBaseUrl(): String {
            val isEmulator = Build.FINGERPRINT.startsWith("generic") ||
                Build.FINGERPRINT.startsWith("unknown") ||
                Build.MODEL.contains("Emulator", ignoreCase = true) ||
                Build.MODEL.contains("Android SDK built for", ignoreCase = true) ||
                Build.PRODUCT.contains("sdk", ignoreCase = true)
            return if (isEmulator) EMULATOR_BASE_URL else USB_LOCALHOST_BASE_URL
        }
    }
}

class SharedPreferencesBackendStore(context: Context) : BackendPreferences {
    private val prefs = context.getSharedPreferences("alertas_prefs", Context.MODE_PRIVATE)

    override fun getBaseUrl(): String =
        prefs.getString(KEY_BASE_URL, null)
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?.let { BackendPreferences.normalizeBackendUrl(it) }
            ?: BackendPreferences.recommendedBaseUrl()

    override fun setBaseUrl(url: String) {
        val cleaned = BackendPreferences.normalizeBackendUrl(url)
        prefs.edit().putString(KEY_BASE_URL, cleaned).apply()
    }

    companion object {
        private const val KEY_BASE_URL = "backend_base_url"
    }
}

interface AlertsRepository {
    suspend fun fetchAlerts(
        baseUrl: String,
        domain: String? = null,
        category: String?,
        sinceHours: Int,
        limit: Int = 200,
    ): Result<AlertsResponse>

    suspend fun triggerSync(baseUrl: String): Result<SyncResult>
}

class NetworkAlertsRepository(
    private val client: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(6, TimeUnit.SECONDS)
        .readTimeout(12, TimeUnit.SECONDS)
        .writeTimeout(10, TimeUnit.SECONDS)
        .build(),
    private val json: Json = Json {
        ignoreUnknownKeys = true
        isLenient = true
        coerceInputValues = true
    },
) : AlertsRepository {

    override suspend fun fetchAlerts(
        baseUrl: String,
        domain: String?,
        category: String?,
        sinceHours: Int,
        limit: Int,
    ): Result<AlertsResponse> = withContext(Dispatchers.IO) {
        runCatching {
            val normalizedBase = BackendPreferences.normalizeBackendUrl(baseUrl)

            if (isStaticFeedUrl(normalizedBase)) {
                val staticUrl = resolveStaticAlertsUrl(normalizedBase)
                val response = executeGetAlerts(staticUrl)
                return@runCatching filterLocally(response, domain, category, sinceHours, limit)
            }

            val parsedBase = "$normalizedBase/api/alerts".toHttpUrlOrNull()
                ?: throw IllegalArgumentException("URL de backend inválido: $baseUrl")

            val urlBuilder = parsedBase.newBuilder()
                .addQueryParameter("since_hours", sinceHours.toString())
                .addQueryParameter("limit", limit.toString())

            if (!domain.isNullOrBlank()) {
                urlBuilder.addQueryParameter("domain", domain)
            }
            if (!category.isNullOrBlank()) {
                urlBuilder.addQueryParameter("category", category)
            }

            val request = Request.Builder()
                .url(urlBuilder.build())
                .header("Accept", "application/json")
                .get()
                .build()

            client.newCall(request).execute().use { response ->
                if (response.code == 404 || response.code == 405) {
                    // Fallback transparente para alojamento estático (ex.: GitHub Pages com domínio próprio)
                    val staticResponse = executeGetAlerts("$normalizedBase/api/alerts.json")
                    return@runCatching filterLocally(staticResponse, domain, category, sinceHours, limit)
                }
                if (!response.isSuccessful) {
                    throw IOException("HTTP ${response.code}: ${response.message}")
                }
                val body = response.body?.string()
                    ?: throw IOException("Resposta vazia do servidor")
                val decoded = json.decodeFromString(AlertsResponse.serializer(), body)
                val filtered = decoded.alerts.filter { alert ->
                    (domain.isNullOrBlank() || alert.effectiveDomain.equals(domain, ignoreCase = true)) &&
                        (category.isNullOrBlank() || alert.category == category)
                }
                decoded.copy(total = filtered.size, alerts = filtered)
            }
        }
    }

    override suspend fun triggerSync(baseUrl: String): Result<SyncResult> = withContext(Dispatchers.IO) {
        runCatching {
            val normalizedBase = BackendPreferences.normalizeBackendUrl(baseUrl)
            if (isStaticFeedUrl(normalizedBase)) {
                return@runCatching SyncResult()
            }
            val url = "$normalizedBase/api/sync".toHttpUrlOrNull()
                ?: throw IllegalArgumentException("URL de backend inválido: $baseUrl")

            val request = Request.Builder()
                .url(url)
                .post("{}".toRequestBody("application/json".toMediaType()))
                .header("Accept", "application/json")
                .build()

            client.newCall(request).execute().use { response ->
                if (response.code == 404 || response.code == 405) {
                    return@runCatching SyncResult()
                }
                if (!response.isSuccessful) {
                    throw IOException("HTTP ${response.code}: ${response.message}")
                }
                val body = response.body?.string() ?: "{}"
                json.decodeFromString(SyncResult.serializer(), body)
            }
        }
    }

    private fun executeGetAlerts(urlString: String): AlertsResponse {
        val parsed = urlString.toHttpUrlOrNull()
            ?: throw IllegalArgumentException("URL inválido: $urlString")
        val request = Request.Builder()
            .url(parsed)
            .header("Accept", "application/json")
            .header("Cache-Control", "no-cache")
            .get()
            .build()
        client.newCall(request).execute().use { response ->
            if (!response.isSuccessful) {
                throw IOException("HTTP ${response.code}: ${response.message}")
            }
            val body = response.body?.string()
                ?: throw IOException("Resposta vazia do servidor")
            return json.decodeFromString(AlertsResponse.serializer(), body)
        }
    }

    companion object {
        fun isStaticFeedUrl(normalizedUrl: String): Boolean {
            val lower = normalizedUrl.lowercase()
            return lower.endsWith(".json") || lower.contains(".github.io")
        }

        fun resolveStaticAlertsUrl(normalizedUrl: String): String =
            if (normalizedUrl.lowercase().endsWith(".json")) {
                normalizedUrl
            } else {
                "$normalizedUrl/api/alerts.json"
            }

        fun filterLocally(
            response: AlertsResponse,
            domain: String? = null,
            category: String?,
            sinceHours: Int,
            limit: Int,
            now: Instant = Instant.now(),
        ): AlertsResponse {
            val cutoff = now.minus(sinceHours.toLong(), ChronoUnit.HOURS)
            val filtered = response.alerts.asSequence()
                .filter { alert ->
                    domain.isNullOrBlank() || alert.effectiveDomain.equals(domain, ignoreCase = true)
                }
                .filter { alert ->
                    category.isNullOrBlank() || alert.category == category
                }
                .filter { alert ->
                    val validUntil = alert.validUntil?.let { runCatching { Instant.parse(it) }.getOrNull() }
                    if (validUntil != null && !validUntil.isBefore(now)) {
                        true
                    } else {
                        val ts = runCatching { Instant.parse(alert.observedAt) }.getOrNull()
                        ts == null || !ts.isBefore(cutoff)
                    }
                }
                .take(limit.coerceAtLeast(1))
                .toList()
            return response.copy(total = filtered.size, alerts = filtered)
        }
    }
}

object DemoAlertsProvider {
    fun buildDemoResponse(domain: String? = null, category: String? = null): AlertsResponse {
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val all = listOf(
            ThreatAlert(
                id = "demo:198.51.100.14",
                ip = "198.51.100.14",
                domain = "cyber",
                title = "198.51.100.14",
                source = "demo",
                category = "port_scan",
                categoryLabel = "Port Scan / Sondagem",
                severity = "critical",
                confidence = 94,
                reports = 18420,
                targets = 412,
                observedAt = now.minus(6, ChronoUnit.MINUTES).toString(),
                description = "Dados de demonstração (backend offline). 18420 registos em 412 alvos.",
                geo = GeoLocation(50.1109, 8.6821, "DE", "Alemanha", "Frankfurt", "AS24940", "Hetzner Online GmbH"),
            ),
            ThreatAlert(
                id = "demo:203.0.113.42",
                ip = "203.0.113.42",
                domain = "cyber",
                title = "203.0.113.42",
                source = "demo",
                category = "brute_force",
                categoryLabel = "Força Bruta (SSH/Login)",
                severity = "high",
                confidence = 88,
                reports = 6310,
                targets = 48,
                observedAt = now.minus(14, ChronoUnit.MINUTES).toString(),
                description = "Tentativas repetidas de autenticação SSH.",
                geo = GeoLocation(37.7749, -122.4194, "US", "Estados Unidos", "São Francisco", "AS14061", "DigitalOcean LLC"),
            ),
            ThreatAlert(
                id = "demo:198.51.100.77",
                ip = "198.51.100.77",
                domain = "cyber",
                title = "198.51.100.77",
                source = "demo",
                category = "web_attack",
                categoryLabel = "Ataque Web / Exploração",
                severity = "high",
                confidence = 84,
                reports = 3190,
                targets = 29,
                observedAt = now.minus(24, ChronoUnit.MINUTES).toString(),
                description = "Sondagem de vulnerabilidades HTTP/CVE.",
                geo = GeoLocation(52.3676, 4.9041, "NL", "Países Baixos", "Amesterdão", "AS16276", "OVH SAS"),
            ),
            ThreatAlert(
                id = "demo:203.0.113.88",
                ip = "203.0.113.88",
                domain = "cyber",
                title = "203.0.113.88",
                source = "demo",
                category = "ddos",
                categoryLabel = "DDoS / Flood",
                severity = "critical",
                confidence = 96,
                reports = 27900,
                targets = 19,
                observedAt = now.minus(35, ChronoUnit.MINUTES).toString(),
                description = "Tráfego anómalo de amplificação UDP.",
                geo = GeoLocation(1.3521, 103.8198, "SG", "Singapura", "Singapura", "AS45102", "Alibaba Cloud"),
            ),
            ThreatAlert(
                id = "demo:192.0.2.55",
                ip = "192.0.2.55",
                domain = "cyber",
                title = "192.0.2.55",
                source = "demo",
                category = "malware",
                categoryLabel = "Malware / Botnet",
                severity = "high",
                confidence = 86,
                reports = 2450,
                targets = 74,
                observedAt = now.minus(48, ChronoUnit.MINUTES).toString(),
                description = "Comunicação associada a nó de botnet.",
                geo = GeoLocation(-23.5505, -46.6333, "BR", "Brasil", "São Paulo", "AS28573", "Claro S.A."),
            ),
            ThreatAlert(
                id = "demo:203.0.113.215",
                ip = "203.0.113.215",
                domain = "cyber",
                title = "203.0.113.215",
                source = "demo",
                category = "recon",
                categoryLabel = "Reconhecimento / Scanner",
                severity = "low",
                confidence = 65,
                reports = 520,
                targets = 18,
                observedAt = now.minus(72, ChronoUnit.MINUTES).toString(),
                description = "Varrimento periódico de portas TCP.",
                geo = GeoLocation(38.7223, -9.1393, "PT", "Portugal", "Lisboa", "AS3243", "MEO Serviços"),
            ),
            ThreatAlert(
                id = "demo:gdacs:FL:9001",
                ip = "GDACS:FL-9001",
                domain = "weather",
                title = "Cheias (Vermelho) — Brasil",
                source = "demo",
                category = "flood",
                categoryLabel = "Cheias / Inundações",
                severity = "critical",
                confidence = 95,
                reports = 1,
                targets = 1,
                observedAt = now.minus(25, ChronoUnit.MINUTES).toString(),
                validUntil = now.plus(24, ChronoUnit.HOURS).toString(),
                description = "Alerta Vermelho GDACS: cheias severas na bacia hidrográfica do sul do Brasil.",
                geo = GeoLocation(-30.0346, -51.2177, "BR", "Brasil", "Rio Grande do Sul", null, "GDACS (ONU / Comissão Europeia)"),
            ),
            ThreatAlert(
                id = "demo:gdacs:TC:9002",
                ip = "GDACS:TC-9002",
                domain = "weather",
                title = "Ciclone / Tempestade (Laranja) — Filipinas",
                source = "demo",
                category = "storm",
                categoryLabel = "Tempestade / Ciclone",
                severity = "high",
                confidence = 85,
                reports = 1,
                targets = 1,
                observedAt = now.minus(40, ChronoUnit.MINUTES).toString(),
                validUntil = now.plus(24, ChronoUnit.HOURS).toString(),
                description = "Alerta Laranja GDACS: ciclone tropical com ventos fortes e precipitação intensa.",
                geo = GeoLocation(14.5995, 120.9842, "PH", "Filipinas", "Luzon", null, "GDACS (ONU / Comissão Europeia)"),
            ),
        )
        val filtered = all.filter { alert ->
            (domain.isNullOrBlank() || alert.domain.equals(domain, ignoreCase = true)) &&
                (category.isNullOrBlank() || alert.category == category)
        }
        return AlertsResponse(
            generatedAt = now.toString(),
            lastSyncAt = now.toString(),
            sources = listOf("demo"),
            categories = DEFAULT_CATEGORIES,
            total = filtered.size,
            alerts = filtered,
        )
    }
}
