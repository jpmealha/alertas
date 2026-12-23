package pt.alertas.app.ui.alerts

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlinx.serialization.json.Json
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import pt.alertas.app.data.AlertsRepository
import pt.alertas.app.data.BackendPreferences
import pt.alertas.app.data.NetworkAlertsRepository
import pt.alertas.app.model.AlertsResponse
import pt.alertas.app.model.GeoLocation
import pt.alertas.app.model.SyncResult
import pt.alertas.app.model.ThreatAlert
import java.io.IOException
import java.time.Instant

@OptIn(ExperimentalCoroutinesApi::class)
class AlertsViewModelTest {
    private val testDispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        Dispatchers.setMain(testDispatcher)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun deserializesBackendJsonPayload() {
        val payload = """
            {
              "generated_at": "2026-12-19T13:30:00Z",
              "last_sync_at": "2026-12-19T13:29:50Z",
              "sync_interval_seconds": 900,
              "sources": ["dshield"],
              "categories": {"port_scan": "Port Scan / Sondagem"},
              "total": 1,
              "alerts": [
                {
                  "id": "dshield:198.51.100.14",
                  "ip": "198.51.100.14",
                  "source": "dshield",
                  "category": "port_scan",
                  "category_label": "Port Scan / Sondagem",
                  "severity": "critical",
                  "confidence": 95,
                  "reports": 18000,
                  "targets": 400,
                  "observed_at": "2026-12-19T13:20:00Z",
                  "description": "18000 registos em 400 alvos",
                  "geo": {
                    "lat": 50.1109,
                    "lon": 8.6821,
                    "country_code": "DE",
                    "country": "Germany",
                    "city": "Frankfurt",
                    "asn": "AS24940",
                    "org": "Hetzner"
                  }
                }
              ]
            }
        """.trimIndent()

        val json = Json { ignoreUnknownKeys = true }
        val decoded = json.decodeFromString(AlertsResponse.serializer(), payload)
        assertEquals(1, decoded.alerts.size)
        assertEquals("198.51.100.14", decoded.alerts.first().ip)
        assertEquals("Frankfurt, Germany", decoded.alerts.first().geo.displayLocation())
    }

    @Test
    fun loadsAlertsAndAppliesCategoryFilter() = runTest {
        val fakeRepo = FakeAlertsRepository(shouldFail = false)
        val fakePrefs = InMemoryPrefs("http://10.0.2.2:8000")
        val vm = AlertsViewModel(fakeRepo, fakePrefs)
        advanceUntilIdle()

        assertFalse(vm.uiState.value.isLoading)
        assertFalse(vm.uiState.value.isDemoMode)
        assertEquals(3, vm.uiState.value.alerts.size)

        vm.selectCategory("port_scan")
        advanceUntilIdle()

        assertEquals("port_scan", vm.uiState.value.selectedCategory)
        assertEquals(1, vm.uiState.value.alerts.size)
        assertEquals("198.51.100.14", vm.uiState.value.alerts.first().ip)

        // Mudar para Meteorologia limpa a categoria incompatível (port_scan) e devolve alertas meteorológicos
        vm.selectDomain("weather")
        advanceUntilIdle()

        assertEquals("weather", vm.uiState.value.selectedDomain)
        assertEquals(null, vm.uiState.value.selectedCategory)
        assertEquals(1, vm.uiState.value.alerts.size)
        assertTrue(vm.uiState.value.alerts.first().isWeather)
        assertEquals("Cheias (Vermelho) — Brasil", vm.uiState.value.alerts.first().displayTitle)
    }

    @Test
    fun fallsBackToDemoDataWhenBackendUnreachable() = runTest {
        val fakeRepo = FakeAlertsRepository(shouldFail = true)
        val fakePrefs = InMemoryPrefs("http://10.0.2.2:8000")
        val vm = AlertsViewModel(fakeRepo, fakePrefs)
        advanceUntilIdle()

        assertTrue(vm.uiState.value.isDemoMode)
        assertTrue(vm.uiState.value.alerts.isNotEmpty())
        assertTrue(vm.uiState.value.alerts.any { it.isWeather })
        assertTrue(vm.uiState.value.alerts.any { !it.isWeather })
        assertTrue(vm.uiState.value.errorBanner != null)
    }

    @Test
    fun normalizesBareIpAndDetectsLocalNetwork() {
        assertEquals("http://192.168.1.141:8000", BackendPreferences.normalizeBackendUrl("192.168.1.141"))
        assertEquals("http://192.168.1.141:8000", BackendPreferences.normalizeBackendUrl("192.168.1.141:8000/"))
        assertEquals("http://192.168.1.141:8000", BackendPreferences.normalizeBackendUrl("http://192.168.1.141"))
        assertEquals("https://alertas.exemplo.pt", BackendPreferences.normalizeBackendUrl("https://alertas.exemplo.pt/"))

        assertTrue(BackendPreferences.isLocalNetworkUrl("192.168.1.141"))
        assertTrue(BackendPreferences.isLocalNetworkUrl("http://10.0.0.5:8000"))
        assertFalse(BackendPreferences.isLocalNetworkUrl("http://127.0.0.1:8000"))
        assertFalse(BackendPreferences.isLocalNetworkUrl("https://alertas.exemplo.pt"))
    }

    @Test
    fun detectsGithubPagesAndFiltersStaticFeedLocally() {
        assertTrue(NetworkAlertsRepository.isStaticFeedUrl("https://paulo.github.io/alertas"))
        assertTrue(NetworkAlertsRepository.isStaticFeedUrl("https://exemplo.pt/api/alerts.json"))
        assertFalse(NetworkAlertsRepository.isStaticFeedUrl("http://192.168.1.141:8000"))
        assertEquals(
            "https://paulo.github.io/alertas/api/alerts.json",
            NetworkAlertsRepository.resolveStaticAlertsUrl("https://paulo.github.io/alertas"),
        )

        val now = Instant.parse("2026-12-19T17:00:00Z")
        val raw = AlertsResponse(
            total = 3,
            alerts = listOf(
                ThreatAlert(
                    id = "1",
                    ip = "45.33.32.156",
                    domain = "cyber",
                    source = "dshield",
                    category = "port_scan",
                    categoryLabel = "Port Scan",
                    severity = "high",
                    confidence = 85,
                    observedAt = "2026-12-19T15:00:00Z", // 2h atrás
                    geo = GeoLocation(50.0, 8.0),
                ),
                ThreatAlert(
                    id = "2",
                    ip = "93.184.216.34",
                    domain = "cyber",
                    source = "dshield",
                    category = "port_scan",
                    categoryLabel = "Port Scan",
                    severity = "medium",
                    confidence = 70,
                    observedAt = "2026-12-18T10:00:00Z", // 31h atrás
                    geo = GeoLocation(38.7, -9.1),
                ),
                ThreatAlert(
                    id = "3",
                    ip = "GDACS:FL-9001",
                    domain = "weather",
                    title = "Cheias (Vermelho) — Brasil",
                    source = "gdacs",
                    category = "flood",
                    categoryLabel = "Cheias / Inundações",
                    severity = "critical",
                    confidence = 95,
                    observedAt = "2026-12-18T09:00:00Z", // 32h atrás, mas ainda válido!
                    validUntil = "2026-12-20T06:00:00Z",
                    geo = GeoLocation(-30.03, -51.22, "BR", "Brasil", "Rio Grande do Sul"),
                ),
            ),
        )

        val last6h = NetworkAlertsRepository.filterLocally(raw, domain = null, category = "port_scan", sinceHours = 6, limit = 50, now = now)
        assertEquals(1, last6h.alerts.size)
        assertEquals("1", last6h.alerts.first().id)

        val weatherOnly6h = NetworkAlertsRepository.filterLocally(raw, domain = "weather", category = null, sinceHours = 6, limit = 50, now = now)
        assertEquals(1, weatherOnly6h.alerts.size)
        assertEquals("3", weatherOnly6h.alerts.first().id)

        val last48h = NetworkAlertsRepository.filterLocally(raw, domain = null, category = null, sinceHours = 48, limit = 50, now = now)
        assertEquals(3, last48h.alerts.size)
    }
}

private class InMemoryPrefs(private var url: String) : BackendPreferences {
    override fun getBaseUrl(): String = url
    override fun setBaseUrl(url: String) {
        this.url = url
    }
}

private class FakeAlertsRepository(private val shouldFail: Boolean) : AlertsRepository {
    private val sampleAlerts = listOf(
        ThreatAlert(
            id = "dshield:198.51.100.14",
            ip = "198.51.100.14",
            domain = "cyber",
            title = "198.51.100.14",
            source = "dshield",
            category = "port_scan",
            categoryLabel = "Port Scan / Sondagem",
            severity = "critical",
            confidence = 95,
            reports = 15000,
            targets = 310,
            observedAt = "2026-12-19T13:20:00Z",
            description = "DShield sample",
            geo = GeoLocation(50.1109, 8.6821, "DE", "Germany", "Frankfurt"),
        ),
        ThreatAlert(
            id = "dshield:203.0.113.42",
            ip = "203.0.113.42",
            domain = "cyber",
            title = "203.0.113.42",
            source = "dshield",
            category = "brute_force",
            categoryLabel = "Força Bruta",
            severity = "high",
            confidence = 85,
            reports = 4000,
            targets = 25,
            observedAt = "2026-12-19T13:15:00Z",
            description = "DShield sample 2",
            geo = GeoLocation(38.7223, -9.1393, "PT", "Portugal", "Lisboa"),
        ),
        ThreatAlert(
            id = "gdacs:FL:9001",
            ip = "GDACS:FL-9001",
            domain = "weather",
            title = "Cheias (Vermelho) — Brasil",
            source = "gdacs",
            category = "flood",
            categoryLabel = "Cheias / Inundações",
            severity = "critical",
            confidence = 95,
            reports = 1,
            targets = 1,
            observedAt = "2026-12-19T13:10:00Z",
            validUntil = "2026-12-20T06:00:00Z",
            description = "Cheias severas no sul do Brasil",
            geo = GeoLocation(-30.0346, -51.2177, "BR", "Brasil", "Rio Grande do Sul", null, "GDACS"),
        ),
    )

    override suspend fun fetchAlerts(
        baseUrl: String,
        domain: String?,
        category: String?,
        sinceHours: Int,
        limit: Int,
    ): Result<AlertsResponse> {
        if (shouldFail) return Result.failure(IOException("Connection refused"))
        val filtered = sampleAlerts.filter { alert ->
            (domain == null || alert.domain == domain) &&
                (category == null || alert.category == category)
        }
        return Result.success(
            AlertsResponse(
                generatedAt = "2026-12-19T13:30:00Z",
                lastSyncAt = "2026-12-19T13:29:00Z",
                sources = listOf("dshield", "gdacs"),
                total = filtered.size,
                alerts = filtered,
            ),
        )
    }

    override suspend fun triggerSync(baseUrl: String): Result<SyncResult> =
        if (shouldFail) Result.failure(IOException("Connection refused"))
        else Result.success(SyncResult(syncedAt = "2026-12-19T13:30:00Z", storedAlerts = 3))
}
