package pt.alertas.app.ui.theme

import androidx.compose.ui.graphics.Color

val primaryLight = Color(0xFF0284C7)
val primaryContainerLight = Color(0xFFE0F2FE)
val secondaryLight = Color(0xFF334155)
val tertiaryLight = Color(0xFFEA580C)

val primaryDark = Color(0xFF38BDF8)
val primaryContainerDark = Color(0xFF0C4A6E)
val secondaryDark = Color(0xFF94A3B8)
val tertiaryDark = Color(0xFFFB923C)

val SurfaceDarkBg = Color(0xFF0B101B)
val SurfaceDarkCard = Color(0xFF141D2F)

val SeverityCriticalColor = Color(0xFFEF4444)
val SeverityHighColor = Color(0xFFFACC15)
val SeverityMediumColor = Color(0xFF3B82F6)
val SeverityLowColor = Color(0xFF86EFAC)

fun severityColor(severity: String): Color = when (severity.lowercase()) {
    "critical" -> SeverityCriticalColor
    "high" -> SeverityHighColor
    "medium" -> SeverityMediumColor
    else -> SeverityLowColor
}
