package pt.alertas.app.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class GeoLocation(
    val lat: Double,
    val lon: Double,
    @SerialName("country_code") val countryCode: String? = null,
    val country: String? = null,
    val city: String? = null,
    val asn: String? = null,
    val org: String? = null,
) {
    fun displayLocation(): String {
        val parts = listOfNotNull(
            city?.takeIf { it.isNotBlank() },
            country?.takeIf { it.isNotBlank() } ?: countryCode?.takeIf { it.isNotBlank() },
        )
        return if (parts.isEmpty()) "Localização aproximada" else parts.joinToString(", ")
    }

    fun displayNetwork(): String {
        val parts = listOfNotNull(
            asn?.takeIf { it.isNotBlank() },
            org?.takeIf { it.isNotBlank() },
        )
        return if (parts.isEmpty()) "ASN desconhecido" else parts.joinToString(" · ")
    }
}

@Serializable
data class ThreatAlert(
    val id: String,
    val ip: String,
    val source: String,
    val category: String,
    @SerialName("category_label") val categoryLabel: String,
    val severity: String,
    val confidence: Int,
    val reports: Int = 1,
    val targets: Int = 0,
    @SerialName("observed_at") val observedAt: String,
    val description: String = "",
    val geo: GeoLocation,
)

@Serializable
data class AlertsResponse(
    @SerialName("generated_at") val generatedAt: String = "",
    @SerialName("last_sync_at") val lastSyncAt: String? = null,
    @SerialName("sync_interval_seconds") val syncIntervalSeconds: Int = 900,
    val sources: List<String> = emptyList(),
    val categories: Map<String, String> = DEFAULT_CATEGORIES,
    val total: Int = 0,
    val alerts: List<ThreatAlert> = emptyList(),
)

@Serializable
data class SyncResult(
    @SerialName("synced_at") val syncedAt: String = "",
    @SerialName("fetched_raw") val fetchedRaw: Int = 0,
    @SerialName("stored_alerts") val storedAlerts: Int = 0,
    @SerialName("sources_used") val sourcesUsed: List<String> = emptyList(),
    val errors: List<String> = emptyList(),
)

val DEFAULT_CATEGORIES: Map<String, String> = linkedMapOf(
    "port_scan" to "Port Scan",
    "brute_force" to "Força Bruta",
    "web_attack" to "Ataque Web",
    "ddos" to "DDoS / Flood",
    "malware" to "Malware",
    "recon" to "Reconhecimento",
)

fun severityLabelPt(severity: String): String = when (severity.lowercase()) {
    "critical" -> "Crítico"
    "high" -> "Alto"
    "medium" -> "Médio"
    else -> "Baixo"
}
