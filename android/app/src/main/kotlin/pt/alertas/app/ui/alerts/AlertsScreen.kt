package pt.alertas.app.ui.alerts

import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.FormatListBulleted
import androidx.compose.material.icons.filled.CloudSync
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Thunderstorm
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import pt.alertas.app.data.BackendPreferences
import pt.alertas.app.model.ThreatAlert
import pt.alertas.app.model.categoryMatchesDomain
import pt.alertas.app.model.severityLabelPt
import pt.alertas.app.ui.theme.SeverityCriticalColor
import pt.alertas.app.ui.theme.SeverityHighColor
import pt.alertas.app.ui.theme.SeverityLowColor
import pt.alertas.app.ui.theme.SeverityMediumColor
import pt.alertas.app.ui.theme.severityColor
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

@Composable
fun AlertsRoute(viewModel: AlertsViewModel) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val localNetworkPermission = "android.permission.ACCESS_LOCAL_NETWORK"

    var hasLocalNetworkPermission by remember {
        mutableStateOf(
            Build.VERSION.SDK_INT < 37 ||
                ContextCompat.checkSelfPermission(context, localNetworkPermission) == PackageManager.PERMISSION_GRANTED,
        )
    }

    val permissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { granted ->
        hasLocalNetworkPermission = granted
        if (granted) {
            viewModel.refreshAlerts()
        }
    }

    val needsLocalNetworkPermission =
        Build.VERSION.SDK_INT >= 37 &&
            !hasLocalNetworkPermission &&
            BackendPreferences.isLocalNetworkUrl(state.backendUrl)

    LaunchedEffect(needsLocalNetworkPermission, state.backendUrl) {
        if (needsLocalNetworkPermission) {
            permissionLauncher.launch(localNetworkPermission)
        }
    }

    AlertsScreen(
        state = state,
        onRefresh = viewModel::refreshAlerts,
        onTriggerSync = viewModel::triggerBackendSync,
        onSelectDomain = viewModel::selectDomain,
        onSelectCategory = viewModel::selectCategory,
        onSelectWindowHours = viewModel::selectWindowHours,
        onSelectTab = viewModel::selectTab,
        onSelectAlert = viewModel::selectAlert,
        onFocusAlertOnMap = viewModel::focusAlertOnMap,
        onUpdateBackendUrl = viewModel::updateBackendUrl,
        needsLocalNetworkPermission = needsLocalNetworkPermission,
        onRequestLocalNetworkPermission = { permissionLauncher.launch(localNetworkPermission) },
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AlertsScreen(
    state: AlertsUiState,
    onRefresh: () -> Unit,
    onTriggerSync: () -> Unit,
    onSelectDomain: (String?) -> Unit = {},
    onSelectCategory: (String?) -> Unit,
    onSelectWindowHours: (Int) -> Unit,
    onSelectTab: (AlertsTab) -> Unit,
    onSelectAlert: (ThreatAlert?) -> Unit,
    onFocusAlertOnMap: (ThreatAlert) -> Unit,
    onUpdateBackendUrl: (String) -> Unit,
    enableNativeMap: Boolean = true,
    needsLocalNetworkPermission: Boolean = false,
    onRequestLocalNetworkPermission: () -> Unit = {},
) {
    var showSettingsDialog by remember { mutableStateOf(false) }

    Scaffold(
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                ),
                title = {
                    Column {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = Icons.Default.Shield,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(20.dp),
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = "Alertas",
                                style = MaterialTheme.typography.titleLarge,
                                fontWeight = FontWeight.Bold,
                            )
                            if (state.isDemoMode) {
                                Spacer(Modifier.width(8.dp))
                                Surface(
                                    color = SeverityMediumColor.copy(alpha = 0.2f),
                                    shape = RoundedCornerShape(999.dp),
                                ) {
                                    Text(
                                        text = "DEMO",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = SeverityMediumColor,
                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                                    )
                                }
                            }
                        }
                        Text(
                            text = "${state.alerts.size} eventos · últimas ${state.selectedWindowHours}h",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                actions = {
                    if (state.isSyncing || state.isLoading) {
                        CircularProgressIndicator(
                            modifier = Modifier
                                .padding(end = 12.dp)
                                .size(20.dp),
                            strokeWidth = 2.dp,
                        )
                    } else {
                        IconButton(onClick = onRefresh) {
                            Icon(Icons.Default.Refresh, contentDescription = "Actualizar")
                        }
                        IconButton(onClick = onTriggerSync) {
                            Icon(Icons.Default.CloudSync, contentDescription = "Sincronizar backend")
                        }
                    }
                    IconButton(onClick = { showSettingsDialog = true }) {
                        Icon(Icons.Default.Settings, contentDescription = "Configurar servidor")
                    }
                },
            )
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = state.activeTab == AlertsTab.MAP,
                    onClick = { onSelectTab(AlertsTab.MAP) },
                    icon = { Icon(Icons.Default.Public, contentDescription = "Mapa") },
                    label = { Text("Mapa") },
                )
                NavigationBarItem(
                    selected = state.activeTab == AlertsTab.LIST,
                    onClick = { onSelectTab(AlertsTab.LIST) },
                    icon = { Icon(Icons.AutoMirrored.Filled.FormatListBulleted, contentDescription = "Lista") },
                    label = { Text("Eventos (${state.alerts.size})") },
                )
            }
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            if (needsLocalNetworkPermission) {
                Surface(
                    color = MaterialTheme.colorScheme.primaryContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = "Android 17 requer permissão de Rede Local para aceder a ${state.backendUrl}.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                            modifier = Modifier.weight(1f),
                        )
                        TextButton(onClick = onRequestLocalNetworkPermission) {
                            Text("Permitir")
                        }
                    }
                }
            }

            if (state.errorBanner != null) {
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            Icons.Default.Warning,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onErrorContainer,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = state.errorBanner,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }

            FilterBar(
                selectedDomain = state.selectedDomain,
                categories = state.categories,
                selectedCategory = state.selectedCategory,
                selectedWindowHours = state.selectedWindowHours,
                onSelectDomain = onSelectDomain,
                onSelectCategory = onSelectCategory,
                onSelectWindowHours = onSelectWindowHours,
            )

            Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                when (state.activeTab) {
                    AlertsTab.MAP -> {
                        if (enableNativeMap) {
                            ThreatMapView(
                                alerts = state.alerts,
                                focusedAlert = state.focusedAlert,
                                darkMap = true,
                                onAlertTapped = onSelectAlert,
                                modifier = Modifier.fillMaxSize(),
                            )
                        } else {
                            Box(
                                modifier = Modifier.fillMaxSize(),
                                contentAlignment = Alignment.Center,
                            ) {
                                Text("Mapa MapLibre (${state.alerts.size} pontos)")
                            }
                        }
                        MapLegendOverlay(
                            modifier = Modifier
                                .align(Alignment.BottomCenter)
                                .padding(bottom = 14.dp, start = 12.dp, end = 12.dp),
                        )
                    }

                    AlertsTab.LIST -> {
                        AlertsListContent(
                            alerts = state.alerts,
                            onAlertClick = onSelectAlert,
                            onShowOnMap = onFocusAlertOnMap,
                        )
                    }
                }
            }
        }
    }

    if (state.selectedAlert != null) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { onSelectAlert(null) },
            sheetState = sheetState,
        ) {
            AlertDetailSheet(
                alert = state.selectedAlert,
                onShowOnMap = {
                    onFocusAlertOnMap(state.selectedAlert)
                },
                onClose = { onSelectAlert(null) },
            )
        }
    }

    if (showSettingsDialog) {
        BackendSettingsDialog(
            currentUrl = state.backendUrl,
            lastSyncAt = state.lastSyncAt,
            onDismiss = { showSettingsDialog = false },
            onSave = { url ->
                onUpdateBackendUrl(url)
                showSettingsDialog = false
            },
        )
    }
}

@Composable
private fun FilterBar(
    selectedDomain: String?,
    categories: Map<String, String>,
    selectedCategory: String?,
    selectedWindowHours: Int,
    onSelectDomain: (String?) -> Unit,
    onSelectCategory: (String?) -> Unit,
    onSelectWindowHours: (Int) -> Unit,
) {
    val visibleCategories = remember(categories, selectedDomain) {
        categories.filterKeys { key -> categoryMatchesDomain(key, selectedDomain) }
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .padding(vertical = 4.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Row(
            modifier = Modifier
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            FilterChip(
                selected = selectedDomain == null,
                onClick = { onSelectDomain(null) },
                label = { Text("Todos") },
            )
            FilterChip(
                selected = selectedDomain == "cyber",
                onClick = { onSelectDomain("cyber") },
                leadingIcon = {
                    Icon(
                        imageVector = Icons.Default.Shield,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                },
                label = { Text("Ciber") },
            )
            FilterChip(
                selected = selectedDomain == "weather",
                onClick = { onSelectDomain("weather") },
                leadingIcon = {
                    Icon(
                        imageVector = Icons.Default.Thunderstorm,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                },
                label = { Text("Meteorologia") },
            )
            Spacer(Modifier.width(4.dp))
            listOf(6, 24, 48).forEach { hours ->
                FilterChip(
                    selected = selectedWindowHours == hours,
                    onClick = { onSelectWindowHours(hours) },
                    label = { Text("${hours}h") },
                )
            }
        }
        Row(
            modifier = Modifier
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            FilterChip(
                selected = selectedCategory == null,
                onClick = { onSelectCategory(null) },
                label = { Text("Todas categorias") },
            )
            visibleCategories.forEach { (key, label) ->
                FilterChip(
                    selected = selectedCategory == key,
                    onClick = { onSelectCategory(key) },
                    label = { Text(label.substringBefore(" /")) },
                )
            }
        }
    }
}

@Composable
private fun MapLegendOverlay(modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(999.dp),
        color = MaterialTheme.colorScheme.surface.copy(alpha = 0.92f),
        tonalElevation = 4.dp,
    ) {
        Row(
            modifier = Modifier
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 14.dp, vertical = 7.dp),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            LegendDot("Crítico", SeverityCriticalColor)
            LegendDot("Alto", SeverityHighColor)
            LegendDot("Médio", SeverityMediumColor)
            LegendDot("Baixo", SeverityLowColor)
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(11.dp)
                        .clip(CircleShape)
                        .background(Color(0xFF0EA5E9))
                        .border(2.dp, Color(0xFF38BDF8), CircleShape),
                )
                Spacer(Modifier.width(5.dp))
                Text(text = "Meteo", style = MaterialTheme.typography.labelSmall)
            }
        }
    }
}

@Composable
private fun LegendDot(label: String, color: Color) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(
            modifier = Modifier
                .size(9.dp)
                .clip(CircleShape)
                .background(color),
        )
        Spacer(Modifier.width(5.dp))
        Text(text = label, style = MaterialTheme.typography.labelSmall)
    }
}

@Composable
private fun AlertsListContent(
    alerts: List<ThreatAlert>,
    onAlertClick: (ThreatAlert) -> Unit,
    onShowOnMap: (ThreatAlert) -> Unit,
) {
    if (alerts.isEmpty()) {
        Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            Text(
                text = "Sem alertas para os filtros seleccionados.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        return
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        items(alerts, key = { it.id }) { alert ->
            val sevColor = severityColor(alert.severity)
            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onAlertClick(alert) },
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                shape = RoundedCornerShape(14.dp),
            ) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = alert.displayTitle,
                            fontFamily = if (alert.isWeather) FontFamily.Default else FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            style = MaterialTheme.typography.titleMedium,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f),
                        )
                        Spacer(Modifier.width(8.dp))
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Surface(
                                color = if (alert.isWeather) {
                                    Color(0xFF0EA5E9).copy(alpha = 0.22f)
                                } else {
                                    MaterialTheme.colorScheme.surfaceVariant
                                },
                                shape = RoundedCornerShape(999.dp),
                            ) {
                                Text(
                                    text = if (alert.isWeather) "Meteo" else "Ciber",
                                    color = if (alert.isWeather) {
                                        Color(0xFF7DD3FC)
                                    } else {
                                        MaterialTheme.colorScheme.onSurfaceVariant
                                    },
                                    style = MaterialTheme.typography.labelSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                                )
                            }
                            Surface(
                                color = sevColor.copy(alpha = 0.18f),
                                shape = RoundedCornerShape(999.dp),
                            ) {
                                Text(
                                    text = severityLabelPt(alert.severity),
                                    color = sevColor,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 3.dp),
                                )
                            }
                        }
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "${alert.categoryLabel} · ${alert.source.uppercase(Locale.ROOT)}",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    Spacer(Modifier.height(4.dp))
                    val summaryLine = if (alert.isWeather) {
                        val validSuffix = alert.validUntil?.let { " · até ${formatIsoTimestamp(it)}" }.orEmpty()
                        "${alert.geo.displayLocation()}$validSuffix"
                    } else {
                        "${alert.geo.displayLocation()} · ${alert.reports} registos · ${alert.confidence}% confiança"
                    }
                    Text(
                        text = summaryLine,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(6.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = formatIsoTimestamp(alert.observedAt),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        TextButton(
                            onClick = { onShowOnMap(alert) },
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                        ) {
                            Text("Ver no mapa")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AlertDetailSheet(
    alert: ThreatAlert,
    onShowOnMap: () -> Unit,
    onClose: () -> Unit,
) {
    val sevColor = severityColor(alert.severity)
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 20.dp)
            .padding(bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = alert.displayTitle,
                fontFamily = if (alert.isWeather) FontFamily.Default else FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                style = MaterialTheme.typography.headlineSmall,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(10.dp))
            Surface(
                color = sevColor.copy(alpha = 0.2f),
                shape = RoundedCornerShape(999.dp),
                modifier = Modifier.border(1.dp, sevColor.copy(alpha = 0.5f), RoundedCornerShape(999.dp)),
            ) {
                Text(
                    text = severityLabelPt(alert.severity),
                    color = sevColor,
                    style = MaterialTheme.typography.labelMedium,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp),
                )
            }
        }

        Text(
            text = if (alert.isWeather) {
                "Meteorologia · ${alert.categoryLabel}"
            } else {
                "Cibersegurança · ${alert.categoryLabel}"
            },
            style = MaterialTheme.typography.titleMedium,
            color = MaterialTheme.colorScheme.primary,
        )

        HorizontalDivider()

        DetailRow("Fonte", alert.source.uppercase(Locale.ROOT))
        DetailRow(if (alert.isWeather) "Actualizado" else "Data / Hora", formatIsoTimestamp(alert.observedAt))
        if (alert.isWeather && !alert.validUntil.isNullOrBlank()) {
            DetailRow("Válido até", formatIsoTimestamp(alert.validUntil))
        }
        DetailRow(if (alert.isWeather) "Região" else "Localização", alert.geo.displayLocation())
        DetailRow(
            "Coordenadas",
            String.format(Locale.US, "%.4f, %.4f", alert.geo.lat, alert.geo.lon),
        )
        if (alert.isWeather) {
            alert.geo.org?.takeIf { it.isNotBlank() }?.let { org ->
                DetailRow("Entidade", org)
            }
        } else {
            DetailRow("Rede / ASN", alert.geo.displayNetwork())
            DetailRow("Registos / Alvos", "${alert.reports} registos · ${alert.targets} alvos")
            DetailRow("Confiança", "${alert.confidence}%")
        }

        if (alert.description.isNotBlank()) {
            Text(
                text = alert.description,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        Spacer(Modifier.height(4.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Button(
                onClick = onShowOnMap,
                modifier = Modifier.weight(1f),
            ) {
                Text("Centrar no mapa")
            }
            OutlinedButton(
                onClick = onClose,
                modifier = Modifier.weight(1f),
            ) {
                Text("Fechar")
            }
        }
    }
}

@Composable
private fun DetailRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.width(12.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.Medium,
        )
    }
}

@Composable
private fun BackendSettingsDialog(
    currentUrl: String,
    lastSyncAt: String?,
    onDismiss: () -> Unit,
    onSave: (String) -> Unit,
) {
    var draftUrl by remember(currentUrl) { mutableStateOf(currentUrl) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Servidor Backend") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Indique o endereço do backend ou GitHub Pages (ex.: https://<utilizador>.github.io/alertas, http://192.168.1.x:8000 ou http://127.0.0.1:8000 via USB).",
                    style = MaterialTheme.typography.bodySmall,
                )
                OutlinedTextField(
                    value = draftUrl,
                    onValueChange = { draftUrl = it },
                    label = { Text("URL do Backend") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = { draftUrl = BackendPreferences.USB_LOCALHOST_BASE_URL }) {
                        Text("USB (127.0.0.1)")
                    }
                    TextButton(onClick = { draftUrl = BackendPreferences.EMULATOR_BASE_URL }) {
                        Text("Emulador")
                    }
                }
                if (lastSyncAt != null) {
                    Text(
                        text = "Última sincronização: ${formatIsoTimestamp(lastSyncAt)}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        },
        confirmButton = {
            Button(onClick = { onSave(draftUrl) }) {
                Text("Guardar")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancelar")
            }
        },
    )
}

private val PT_FORMATTER: DateTimeFormatter =
    DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm", Locale.forLanguageTag("pt-PT"))
        .withZone(ZoneId.systemDefault())

fun formatIsoTimestamp(raw: String): String =
    runCatching { PT_FORMATTER.format(Instant.parse(raw)) }.getOrDefault(raw)
