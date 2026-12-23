package pt.alertas.app.ui.alerts

import android.graphics.Color as AndroidColor
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import org.maplibre.android.MapLibre
import org.maplibre.android.camera.CameraPosition
import org.maplibre.android.camera.CameraUpdateFactory
import org.maplibre.android.geometry.LatLng
import org.maplibre.android.maps.MapLibreMap
import org.maplibre.android.maps.MapView
import org.maplibre.android.maps.Style
import org.maplibre.android.style.expressions.Expression
import org.maplibre.android.style.layers.CircleLayer
import org.maplibre.android.style.layers.PropertyFactory
import org.maplibre.android.style.sources.GeoJsonSource
import org.maplibre.geojson.Feature
import org.maplibre.geojson.FeatureCollection
import org.maplibre.geojson.Point
import pt.alertas.app.model.ThreatAlert

private const val ALERTS_SOURCE_ID = "alertas-geojson-source"
private const val ALERTS_HALO_LAYER_ID = "alertas-halo-layer"
private const val ALERTS_CORE_LAYER_ID = "alertas-core-layer"
private const val ALERTS_WEATHER_HALO_LAYER_ID = "alertas-weather-halo-layer"
private const val ALERTS_WEATHER_CORE_LAYER_ID = "alertas-weather-core-layer"
private const val ALERTS_WEATHER_CENTER_LAYER_ID = "alertas-weather-center-layer"
private const val OPENFREEMAP_DARK_STYLE = "https://tiles.openfreemap.org/styles/dark"
private const val OPENFREEMAP_LIGHT_STYLE = "https://tiles.openfreemap.org/styles/positron"

@Composable
fun ThreatMapView(
    alerts: List<ThreatAlert>,
    focusedAlert: ThreatAlert?,
    darkMap: Boolean,
    onAlertTapped: (ThreatAlert) -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val latestAlerts by rememberUpdatedState(alerts)
    val latestOnAlertTapped by rememberUpdatedState(onAlertTapped)

    val mapView = remember {
        MapLibre.getInstance(context.applicationContext)
        MapView(context).apply { onCreate(null) }
    }

    var mapRef by remember { mutableStateOf<MapLibreMap?>(null) }
    var styleReady by remember { mutableStateOf(false) }

    DisposableEffect(lifecycleOwner, mapView) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_START -> mapView.onStart()
                Lifecycle.Event.ON_RESUME -> mapView.onResume()
                Lifecycle.Event.ON_PAUSE -> mapView.onPause()
                Lifecycle.Event.ON_STOP -> mapView.onStop()
                Lifecycle.Event.ON_DESTROY -> mapView.onDestroy()
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
            mapView.onPause()
            mapView.onStop()
            mapView.onDestroy()
        }
    }

    val styleUrl = if (darkMap) OPENFREEMAP_DARK_STYLE else OPENFREEMAP_LIGHT_STYLE

    LaunchedEffect(mapRef, styleUrl) {
        val map = mapRef ?: return@LaunchedEffect
        styleReady = false
        map.setStyle(Style.Builder().fromUri(styleUrl)) { style ->
            ensureAlertLayers(style, buildFeatureCollection(latestAlerts))
            styleReady = true
        }
    }

    LaunchedEffect(alerts, styleReady) {
        if (!styleReady) return@LaunchedEffect
        val style = mapRef?.style ?: return@LaunchedEffect
        val source = style.getSourceAs<GeoJsonSource>(ALERTS_SOURCE_ID)
        if (source != null) {
            source.setGeoJson(buildFeatureCollection(alerts))
        } else {
            ensureAlertLayers(style, buildFeatureCollection(alerts))
        }
    }

    LaunchedEffect(focusedAlert, mapRef) {
        val target = focusedAlert ?: return@LaunchedEffect
        val map = mapRef ?: return@LaunchedEffect
        val update = CameraUpdateFactory.newLatLngZoom(
            LatLng(target.geo.lat, target.geo.lon),
            5.2,
        )
        map.animateCamera(update, 650)
    }

    AndroidView(
        modifier = modifier.fillMaxSize(),
        factory = {
            mapView.getMapAsync { map ->
                map.cameraPosition = CameraPosition.Builder()
                    .target(LatLng(38.7223, -9.1393))
                    .zoom(2.0)
                    .build()

                map.addOnMapClickListener { point ->
                    val screenPoint = map.projection.toScreenLocation(point)
                    val features = map.queryRenderedFeatures(
                        screenPoint,
                        ALERTS_WEATHER_CENTER_LAYER_ID,
                        ALERTS_WEATHER_CORE_LAYER_ID,
                        ALERTS_WEATHER_HALO_LAYER_ID,
                        ALERTS_CORE_LAYER_ID,
                        ALERTS_HALO_LAYER_ID,
                    )
                    val tappedId = features.firstOrNull()?.getStringProperty("id")
                    if (tappedId != null) {
                        val alert = latestAlerts.firstOrNull { it.id == tappedId }
                        if (alert != null) {
                            latestOnAlertTapped(alert)
                            return@addOnMapClickListener true
                        }
                    }
                    false
                }

                mapRef = map
            }
            mapView
        },
    )
}

private fun buildFeatureCollection(alerts: List<ThreatAlert>): FeatureCollection {
    val features = alerts.map { alert ->
        Feature.fromGeometry(Point.fromLngLat(alert.geo.lon, alert.geo.lat)).apply {
            addStringProperty("id", alert.id)
            addStringProperty("ip", alert.ip)
            addStringProperty("domain", alert.effectiveDomain)
            addStringProperty("severity", alert.severity.lowercase())
            addStringProperty("category", alert.category)
            addNumberProperty("confidence", alert.confidence)
        }
    }
    return FeatureCollection.fromFeatures(features)
}

private fun ensureAlertLayers(style: Style, initialCollection: FeatureCollection) {
    if (style.getSource(ALERTS_SOURCE_ID) == null) {
        style.addSource(GeoJsonSource(ALERTS_SOURCE_ID, initialCollection))
    }

    val severityColorExpr = Expression.match(
        Expression.get("severity"),
        Expression.color(AndroidColor.parseColor("#86EFAC")),
        Expression.stop("critical", Expression.color(AndroidColor.parseColor("#EF4444"))),
        Expression.stop("high", Expression.color(AndroidColor.parseColor("#FACC15"))),
        Expression.stop("medium", Expression.color(AndroidColor.parseColor("#3B82F6"))),
        Expression.stop("low", Expression.color(AndroidColor.parseColor("#86EFAC"))),
    )

    val isCyberFilter = Expression.neq(Expression.get("domain"), Expression.literal("weather"))
    val isWeatherFilter = Expression.eq(Expression.get("domain"), Expression.literal("weather"))

    if (style.getLayer(ALERTS_HALO_LAYER_ID) == null) {
        val haloLayer = CircleLayer(ALERTS_HALO_LAYER_ID, ALERTS_SOURCE_ID)
            .withFilter(isCyberFilter)
            .withProperties(
                PropertyFactory.circleRadius(16f),
                PropertyFactory.circleColor(severityColorExpr),
                PropertyFactory.circleOpacity(0.26f),
            )
        style.addLayer(haloLayer)
    }

    if (style.getLayer(ALERTS_CORE_LAYER_ID) == null) {
        val coreLayer = CircleLayer(ALERTS_CORE_LAYER_ID, ALERTS_SOURCE_ID)
            .withFilter(isCyberFilter)
            .withProperties(
                PropertyFactory.circleRadius(7f),
                PropertyFactory.circleColor(severityColorExpr),
                PropertyFactory.circleStrokeWidth(1.8f),
                PropertyFactory.circleStrokeColor(AndroidColor.WHITE),
            )
        style.addLayer(coreLayer)
    }

    if (style.getLayer(ALERTS_WEATHER_HALO_LAYER_ID) == null) {
        val weatherHalo = CircleLayer(ALERTS_WEATHER_HALO_LAYER_ID, ALERTS_SOURCE_ID)
            .withFilter(isWeatherFilter)
            .withProperties(
                PropertyFactory.circleRadius(20f),
                PropertyFactory.circleColor(AndroidColor.parseColor("#0EA5E9")),
                PropertyFactory.circleOpacity(0.26f),
            )
        style.addLayer(weatherHalo)
    }

    if (style.getLayer(ALERTS_WEATHER_CORE_LAYER_ID) == null) {
        val weatherCore = CircleLayer(ALERTS_WEATHER_CORE_LAYER_ID, ALERTS_SOURCE_ID)
            .withFilter(isWeatherFilter)
            .withProperties(
                PropertyFactory.circleRadius(9f),
                PropertyFactory.circleColor(severityColorExpr),
                PropertyFactory.circleStrokeWidth(2.8f),
                PropertyFactory.circleStrokeColor(AndroidColor.parseColor("#38BDF8")),
            )
        style.addLayer(weatherCore)
    }

    if (style.getLayer(ALERTS_WEATHER_CENTER_LAYER_ID) == null) {
        val weatherCenter = CircleLayer(ALERTS_WEATHER_CENTER_LAYER_ID, ALERTS_SOURCE_ID)
            .withFilter(isWeatherFilter)
            .withProperties(
                PropertyFactory.circleRadius(2.4f),
                PropertyFactory.circleColor(AndroidColor.WHITE),
            )
        style.addLayer(weatherCenter)
    }
}
