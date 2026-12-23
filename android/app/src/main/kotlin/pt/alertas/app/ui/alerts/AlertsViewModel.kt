package pt.alertas.app.ui.alerts

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import pt.alertas.app.data.AlertsRepository
import pt.alertas.app.data.BackendPreferences
import pt.alertas.app.data.DemoAlertsProvider
import pt.alertas.app.model.DEFAULT_CATEGORIES
import pt.alertas.app.model.DEFAULT_DOMAINS
import pt.alertas.app.model.ThreatAlert
import pt.alertas.app.model.categoryMatchesDomain

enum class AlertsTab { MAP, LIST }

data class AlertsUiState(
    val alerts: List<ThreatAlert> = emptyList(),
    val domains: Map<String, String> = DEFAULT_DOMAINS,
    val selectedDomain: String? = null,
    val categories: Map<String, String> = DEFAULT_CATEGORIES,
    val selectedCategory: String? = null,
    val selectedWindowHours: Int = 24,
    val selectedAlert: ThreatAlert? = null,
    val focusedAlert: ThreatAlert? = null,
    val activeTab: AlertsTab = AlertsTab.MAP,
    val backendUrl: String = BackendPreferences.DEFAULT_BASE_URL,
    val lastSyncAt: String? = null,
    val sources: List<String> = emptyList(),
    val isLoading: Boolean = true,
    val isSyncing: Boolean = false,
    val isDemoMode: Boolean = false,
    val errorBanner: String? = null,
)

class AlertsViewModel(
    private val repository: AlertsRepository,
    private val preferences: BackendPreferences,
) : ViewModel() {

    private val _uiState = MutableStateFlow(
        AlertsUiState(backendUrl = preferences.getBaseUrl())
    )
    val uiState: StateFlow<AlertsUiState> = _uiState.asStateFlow()

    init {
        refreshAlerts()
    }

    fun refreshAlerts() {
        val current = _uiState.value
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorBanner = null) }
            val result = repository.fetchAlerts(
                baseUrl = current.backendUrl,
                domain = current.selectedDomain,
                category = current.selectedCategory,
                sinceHours = current.selectedWindowHours,
            )
            result.fold(
                onSuccess = { response ->
                    _uiState.update {
                        it.copy(
                            alerts = response.alerts,
                            domains = response.domains.ifEmpty { DEFAULT_DOMAINS },
                            categories = response.categories.ifEmpty { DEFAULT_CATEGORIES },
                            lastSyncAt = response.lastSyncAt,
                            sources = response.sources,
                            isLoading = false,
                            isDemoMode = response.alerts.isNotEmpty() && response.alerts.all { a -> a.source == "demo" },
                            errorBanner = null,
                        )
                    }
                },
                onFailure = { error ->
                    val demo = DemoAlertsProvider.buildDemoResponse(
                        domain = current.selectedDomain,
                        category = current.selectedCategory,
                    )
                    _uiState.update {
                        it.copy(
                            alerts = demo.alerts,
                            domains = demo.domains,
                            categories = demo.categories,
                            lastSyncAt = demo.lastSyncAt,
                            sources = demo.sources,
                            isLoading = false,
                            isDemoMode = true,
                            errorBanner = "Sem ligação ao backend (${error.message ?: "erro de rede"}). A mostrar dados de demonstração.",
                        )
                    }
                },
            )
        }
    }

    fun triggerBackendSync() {
        val url = _uiState.value.backendUrl
        viewModelScope.launch {
            _uiState.update { it.copy(isSyncing = true, errorBanner = null) }
            val syncResult = repository.triggerSync(url)
            _uiState.update { it.copy(isSyncing = false) }
            syncResult.onFailure { err ->
                _uiState.update {
                    it.copy(errorBanner = "Falha na sincronização: ${err.message ?: "sem ligação"}")
                }
            }
            refreshAlerts()
        }
    }

    fun selectDomain(domain: String?) {
        if (_uiState.value.selectedDomain == domain) return
        _uiState.update { current ->
            val keepCat = current.selectedCategory?.takeIf { cat -> categoryMatchesDomain(cat, domain) }
            current.copy(
                selectedDomain = domain,
                selectedCategory = keepCat,
                selectedAlert = null,
            )
        }
        refreshAlerts()
    }

    fun selectCategory(category: String?) {
        if (_uiState.value.selectedCategory == category) return
        _uiState.update { it.copy(selectedCategory = category, selectedAlert = null) }
        refreshAlerts()
    }

    fun selectWindowHours(hours: Int) {
        if (_uiState.value.selectedWindowHours == hours) return
        _uiState.update { it.copy(selectedWindowHours = hours) }
        refreshAlerts()
    }

    fun selectTab(tab: AlertsTab) {
        _uiState.update { it.copy(activeTab = tab) }
    }

    fun selectAlert(alert: ThreatAlert?) {
        _uiState.update { it.copy(selectedAlert = alert) }
    }

    fun focusAlertOnMap(alert: ThreatAlert) {
        _uiState.update {
            it.copy(
                activeTab = AlertsTab.MAP,
                focusedAlert = alert,
                selectedAlert = alert,
            )
        }
    }

    fun updateBackendUrl(newUrl: String) {
        val cleaned = BackendPreferences.normalizeBackendUrl(newUrl)
        if (cleaned.isEmpty()) return
        preferences.setBaseUrl(cleaned)
        _uiState.update { it.copy(backendUrl = cleaned) }
        refreshAlerts()
    }

    companion object {
        fun factory(
            repository: AlertsRepository,
            preferences: BackendPreferences,
        ): ViewModelProvider.Factory = object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T {
                return AlertsViewModel(repository, preferences) as T
            }
        }
    }
}
