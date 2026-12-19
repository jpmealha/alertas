package pt.alertas.app.ui.alerts

import androidx.activity.ComponentActivity
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import org.junit.Rule
import org.junit.Test
import pt.alertas.app.data.DemoAlertsProvider
import pt.alertas.app.ui.theme.AlertasTheme

class AlertsScreenTest {

    @get:Rule
    val composeTestRule = createAndroidComposeRule<ComponentActivity>()

    @Test
    fun displaysHeaderAndAlertsListTab() {
        val demo = DemoAlertsProvider.buildDemoResponse()
        val state = AlertsUiState(
            alerts = demo.alerts,
            activeTab = AlertsTab.LIST,
            isLoading = false,
            isDemoMode = true,
        )

        composeTestRule.setContent {
            AlertasTheme(darkTheme = true) {
                AlertsScreen(
                    state = state,
                    onRefresh = {},
                    onTriggerSync = {},
                    onSelectCategory = {},
                    onSelectWindowHours = {},
                    onSelectTab = {},
                    onSelectAlert = {},
                    onFocusAlertOnMap = {},
                    onUpdateBackendUrl = {},
                    enableNativeMap = false,
                )
            }
        }

        composeTestRule.onNodeWithText("Alertas").assertExists()
        composeTestRule.onNodeWithText("198.51.100.14").assertExists()
    }
}
