package pt.alertas.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.lifecycle.viewmodel.compose.viewModel
import org.maplibre.android.MapLibre
import pt.alertas.app.data.NetworkAlertsRepository
import pt.alertas.app.data.SharedPreferencesBackendStore
import pt.alertas.app.ui.alerts.AlertsRoute
import pt.alertas.app.ui.alerts.AlertsViewModel
import pt.alertas.app.ui.theme.AlertasTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        MapLibre.getInstance(applicationContext)

        val repository = NetworkAlertsRepository()
        val preferences = SharedPreferencesBackendStore(applicationContext)

        enableEdgeToEdge()
        setContent {
            AlertasTheme(darkTheme = true) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    val alertsViewModel: AlertsViewModel = viewModel(
                        factory = AlertsViewModel.factory(repository, preferences),
                    )
                    AlertsRoute(viewModel = alertsViewModel)
                }
            }
        }
    }
}
