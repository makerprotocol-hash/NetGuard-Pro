package com.example

import android.media.AudioManager
import android.media.ToneGenerator
import android.os.Bundle
import android.view.HapticFeedbackConstants
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Router
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.example.auth.authStateFlow
import com.example.data.local.AssetCatalogSeeder
import com.example.data.local.NetGuardDatabase
import com.example.data.remote.ExternalIntelClient
import com.example.data.remote.FirestoreScanRepository
import com.example.data.remote.GeminiAnalysisRepository
import com.example.scanner.NetworkScannerEngine
import com.example.security.DeviceIntegrityChecker
import com.example.security.SecurePrefsManager
import com.example.security.configureAppCheck
import com.example.ui.MainViewModel
import com.example.ui.ScanExecutionState
import com.example.ui.ScannerUiEvent
import com.example.ui.screens.AuthScreen
import com.example.ui.screens.HistoryScreen
import com.example.ui.screens.HomeScreen
import com.example.ui.screens.NetworkToolsScreen
import com.example.ui.screens.ResultsScreen
import com.example.ui.screens.RouterDevicesScreen
import com.example.ui.screens.SettingsScreen
import com.example.ui.screens.SplashScreen
import com.example.ui.screens.TopologyScreen
import com.example.ui.stringsFor
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.NetGuardProTheme
import com.example.ui.theme.RiskHighOrange
import com.example.ui.theme.RiskLowGreen
import com.example.worker.ScheduledScanWorker
import com.google.firebase.Firebase
import com.google.firebase.auth.auth
import kotlinx.coroutines.delay

private object Routes {
    const val HOME = "home"
    const val ROUTER = "router"
    const val HISTORY = "history"
    const val TOPOLOGY = "topology"
    const val TOOLS = "tools"
    const val SETTINGS = "settings"
    const val RESULTS = "results"
}

private data class BottomNavDest(
    val route: String,
    val label: String,
    val icon: ImageVector,
    val tag: String
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Initialize Firebase & App Check BEFORE enableEdgeToEdge, setContent, or any ViewModel/Firebase call
        configureAppCheck(this, intent)
        ScheduledScanWorker.ensureNotificationChannel(this)

        enableEdgeToEdge()
        setContent {
            val context = LocalContext.current
            val prefsBootstrap = remember(context) { SecurePrefsManager(context.applicationContext) }
            val initialSettings = remember(prefsBootstrap) { prefsBootstrap.loadSettings() }

            var activeTheme by remember { mutableStateOf(initialSettings.themeMode) }
            var activeLanguage by remember { mutableStateOf(initialSettings.language) }
            var showSplash by rememberSaveable { mutableStateOf(true) }

            var isGuestActive by remember { mutableStateOf(prefsBootstrap.hasActiveGuestSession()) }
            var guestRemainingMillis by remember { mutableLongStateOf(prefsBootstrap.getGuestRemainingMillis()) }
            var guestExpired by remember { mutableStateOf(prefsBootstrap.hasGuestTrialExpired()) }
            var guestAlreadyStarted by remember { mutableStateOf(prefsBootstrap.hasGuestTrialStarted()) }

            val currentUser by Firebase.auth.authStateFlow()
                .collectAsStateWithLifecycle(initialValue = Firebase.auth.currentUser)

            LaunchedEffect(isGuestActive, currentUser) {
                if (isGuestActive && currentUser == null) {
                    while (true) {
                        val rem = prefsBootstrap.getGuestRemainingMillis()
                        guestRemainingMillis = rem
                        if (rem <= 0L) {
                            isGuestActive = false
                            guestExpired = true
                            break
                        }
                        delay(1_000L)
                    }
                }
            }

            NetGuardProTheme(themeMode = activeTheme) {
                when {
                    showSplash -> {
                        SplashScreen(onFinished = { showSplash = false })
                    }
                    currentUser != null -> {
                        val user = currentUser!!
                        key(user.uid) {
                            NetGuardAuthenticatedApp(
                                currentUserId = user.uid,
                                userEmail = user.email.orEmpty(),
                                isGuest = false,
                                guestRemainingMillis = 0L,
                                onRequestGoogleSignIn = {},
                                onAppearanceChanged = { theme, lang ->
                                    activeTheme = theme
                                    activeLanguage = lang
                                }
                            )
                        }
                    }
                    isGuestActive -> {
                        key(MainViewModel.GUEST_USER_ID) {
                            NetGuardAuthenticatedApp(
                                currentUserId = MainViewModel.GUEST_USER_ID,
                                userEmail = "",
                                isGuest = true,
                                guestRemainingMillis = guestRemainingMillis,
                                onRequestGoogleSignIn = {
                                    isGuestActive = false
                                    guestAlreadyStarted = prefsBootstrap.hasGuestTrialStarted()
                                    guestRemainingMillis = prefsBootstrap.getGuestRemainingMillis()
                                    guestExpired = prefsBootstrap.hasGuestTrialExpired()
                                },
                                onAppearanceChanged = { theme, lang ->
                                    activeTheme = theme
                                    activeLanguage = lang
                                }
                            )
                        }
                    }
                    else -> {
                        AuthScreen(
                            strings = stringsFor(activeLanguage),
                            guestExpired = guestExpired,
                            guestAlreadyStarted = guestAlreadyStarted,
                            guestRemainingMillis = guestRemainingMillis,
                            onAuthSuccess = { isGuestActive = false },
                            onContinueAsGuest = {
                                prefsBootstrap.startGuestSessionIfUnset()
                                guestAlreadyStarted = true
                                val rem = prefsBootstrap.getGuestRemainingMillis()
                                guestRemainingMillis = rem
                                if (rem > 0L) {
                                    guestExpired = false
                                    isGuestActive = true
                                } else {
                                    guestExpired = true
                                    isGuestActive = false
                                }
                            }
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun NetGuardAuthenticatedApp(
    currentUserId: String,
    userEmail: String,
    isGuest: Boolean,
    guestRemainingMillis: Long,
    onRequestGoogleSignIn: () -> Unit,
    onAppearanceChanged: (com.example.ui.theme.ThemeMode, com.example.model.AppLanguage) -> Unit
) {
    val context = LocalContext.current
    val appContext = context.applicationContext
    val view = LocalView.current

    val vm: MainViewModel = viewModel(
        key = currentUserId,
        factory = viewModelFactory {
            initializer {
                val db = NetGuardDatabase.getInstance(appContext)
                val seeder = AssetCatalogSeeder(appContext, db.cveDao(), db.ouiDao())
                val intelClient = ExternalIntelClient()
                val prefs = SecurePrefsManager(appContext)
                val engine = NetworkScannerEngine(
                    context = appContext,
                    cveDao = db.cveDao(),
                    seeder = seeder,
                    intelClient = intelClient
                )
                val firestoreRepo = FirestoreScanRepository(appContext)
                val geminiRepo = GeminiAnalysisRepository()
                MainViewModel(
                    currentUserId = currentUserId,
                    appContext = appContext,
                    scanDao = db.scanDao(),
                    cveDao = db.cveDao(),
                    firestoreRepo = firestoreRepo,
                    geminiRepo = geminiRepo,
                    scannerEngine = engine,
                    intelClient = intelClient,
                    prefsManager = prefs,
                    seeder = seeder
                )
            }
        }
    )

    val settings by vm.settings.collectAsStateWithLifecycle()
    val scanState by vm.scanState.collectAsStateWithLifecycle()
    val partialHosts by vm.lastPartialHosts.collectAsStateWithLifecycle()
    val activeReport by vm.activeReport.collectAsStateWithLifecycle()
    val aiState by vm.aiState.collectAsStateWithLifecycle()
    val historyState by vm.historyState.collectAsStateWithLifecycle()
    val diffResult by vm.diffResult.collectAsStateWithLifecycle()
    val cveCount by vm.cveCount.collectAsStateWithLifecycle()
    val isSyncingCves by vm.isSyncingCves.collectAsStateWithLifecycle()
    val rootProbe by vm.rootProbe.collectAsStateWithLifecycle()
    var requestedToolIndex by remember { mutableIntStateOf(0) }

    LaunchedEffect(settings.themeMode, settings.language) {
        onAppearanceChanged(settings.themeMode, settings.language)
    }

    val strings = remember(settings.language) { stringsFor(settings.language) }
    val integrityReport = remember(appContext) { DeviceIntegrityChecker.check(appContext) }
    val snackbarHostState = remember { SnackbarHostState() }
    val navController = rememberNavController()
    val navBackStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = navBackStackEntry?.destination?.route ?: Routes.HOME

    val toneGenerator = remember {
        runCatching { ToneGenerator(AudioManager.STREAM_NOTIFICATION, 55) }.getOrNull()
    }
    DisposableEffect(toneGenerator) {
        onDispose {
            runCatching { toneGenerator?.release() }
        }
    }

    LaunchedEffect(vm) {
        vm.events.collect { event ->
            when (event) {
                is ScannerUiEvent.PortDiscoveredPing -> {
                    runCatching { toneGenerator?.startTone(ToneGenerator.TONE_PROP_BEEP, 45) }
                }
                is ScannerUiEvent.ScanStartedHaptic -> {
                    view.performHapticFeedback(HapticFeedbackConstants.CONTEXT_CLICK)
                }
                is ScannerUiEvent.ScanCompletedHaptic -> {
                    view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                }
                is ScannerUiEvent.ToastMessage -> {
                    snackbarHostState.showSnackbar(event.text)
                }
            }
        }
    }

    LaunchedEffect(scanState) {
        if (scanState is ScanExecutionState.Completed) {
            val shouldNavigate = (scanState as ScanExecutionState.Completed).navigateToResults
            vm.resetScanExecutionState()
            if (shouldNavigate) {
                navController.navigate(Routes.RESULTS) {
                    launchSingleTop = true
                }
            }
        }
    }

    val bottomNavItems = remember(strings) {
        listOf(
            BottomNavDest(Routes.HOME, strings.navHome, Icons.Default.Radar, "nav_home"),
            BottomNavDest(Routes.ROUTER, strings.navRouter, Icons.Default.Router, "nav_router"),
            BottomNavDest(Routes.HISTORY, strings.navHistory, Icons.Default.History, "nav_history"),
            BottomNavDest(Routes.TOPOLOGY, strings.navTopology, Icons.Default.Hub, "nav_topology"),
            BottomNavDest(Routes.TOOLS, strings.navTools, Icons.Default.Build, "nav_tools")
        )
    }

    val railNavItems = remember(strings) {
        bottomNavItems + BottomNavDest(Routes.SETTINGS, strings.navSettings, Icons.Default.Settings, "nav_settings")
    }

    val showChromeNav = currentRoute != Routes.RESULTS

    val navigateToDest: (String) -> Unit = { route ->
        navController.navigate(route) {
            popUpTo(navController.graph.findStartDestination().id) {
                saveState = true
            }
            launchSingleTop = true
            restoreState = true
        }
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val useRail = maxWidth >= 600.dp

        Row(modifier = Modifier.fillMaxSize()) {
            if (useRail && showChromeNav) {
                NavigationRail(
                    containerColor = MaterialTheme.colorScheme.surface
                ) {
                    railNavItems.forEach { dest ->
                        NavigationRailItem(
                            selected = currentRoute == dest.route,
                            onClick = { navigateToDest(dest.route) },
                            icon = { Icon(dest.icon, contentDescription = dest.label) },
                            label = { Text(dest.label) },
                            modifier = Modifier.testTag(dest.tag)
                        )
                    }
                }
            }

            Scaffold(
                modifier = Modifier.weight(1f),
                contentWindowInsets = WindowInsets.safeDrawing,
                snackbarHost = { SnackbarHost(snackbarHostState) },
                topBar = {
                    if (showChromeNav) {
                        TopAppBar(
                            colors = TopAppBarDefaults.topAppBarColors(
                                containerColor = MaterialTheme.colorScheme.surface
                            ),
                            title = {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Icon(
                                        imageVector = Icons.Default.Shield,
                                        contentDescription = null,
                                        tint = ElectricCyan,
                                        modifier = Modifier.size(20.dp)
                                    )
                                    Text(
                                        text = "NetGuard Pro",
                                        style = MaterialTheme.typography.titleMedium,
                                        fontWeight = FontWeight.Bold
                                    )
                                    if (scanState is ScanExecutionState.Scanning) {
                                        Text(
                                            text = "BG SCAN",
                                            style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                            color = ElectricCyan,
                                            modifier = Modifier
                                                .background(ElectricCyan.copy(alpha = 0.14f), RoundedCornerShape(6.dp))
                                                .padding(horizontal = 6.dp, vertical = 2.dp)
                                        )
                                    }
                                    if (settings.useRootMode) {
                                        Text(
                                            text = "ROOT",
                                            style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                            color = RiskLowGreen,
                                            modifier = Modifier
                                                .background(RiskLowGreen.copy(alpha = 0.14f), RoundedCornerShape(6.dp))
                                                .padding(horizontal = 6.dp, vertical = 2.dp)
                                        )
                                    }
                                }
                            },
                            actions = {
                                if (!useRail) {
                                    IconButton(
                                        onClick = { navigateToDest(Routes.SETTINGS) },
                                        modifier = Modifier.testTag("nav_settings")
                                    ) {
                                        Icon(
                                            imageVector = Icons.Default.Settings,
                                            contentDescription = strings.navSettings,
                                            tint = if (currentRoute == Routes.SETTINGS) ElectricCyan else MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                }
                            }
                        )
                    }
                },
                bottomBar = {
                    if (!useRail && showChromeNav) {
                        NavigationBar(
                            containerColor = MaterialTheme.colorScheme.surface
                        ) {
                            bottomNavItems.forEach { dest ->
                                NavigationBarItem(
                                    selected = currentRoute == dest.route,
                                    onClick = { navigateToDest(dest.route) },
                                    icon = { Icon(dest.icon, contentDescription = dest.label) },
                                    label = { Text(dest.label, maxLines = 1) },
                                    modifier = Modifier.testTag(dest.tag)
                                )
                            }
                        }
                    }
                }
            ) { innerPadding ->
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding)
                ) {
                    if (isGuest && showChromeNav) {
                        GuestTrialCountdownBanner(
                            remainingMillis = guestRemainingMillis,
                            onSignInClick = onRequestGoogleSignIn
                        )
                    }

                    NavHost(
                        navController = navController,
                        startDestination = Routes.HOME,
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxWidth()
                    ) {
                        composable(Routes.HOME) {
                            HomeScreen(
                                strings = strings,
                                initialTarget = settings.lastTarget,
                                scanState = scanState,
                                lastReport = activeReport,
                                integrityReport = integrityReport,
                                useRootMode = settings.useRootMode,
                                onEnableRootMode = { vm.setRootModeEnabled(true) },
                                onOpenTool = { idx ->
                                    requestedToolIndex = idx
                                    navigateToDest(Routes.TOOLS)
                                },
                                onOpenRouter = { navigateToDest(Routes.ROUTER) },
                                onStartScan = { target, profile -> vm.startScan(target, profile) },
                                onStopScan = { vm.stopScan() },
                                onViewResults = {
                                    if (activeReport != null) {
                                        navController.navigate(Routes.RESULTS) { launchSingleTop = true }
                                    }
                                }
                            )
                        }

                        composable(Routes.ROUTER) {
                            RouterDevicesScreen(
                                report = activeReport,
                                scanState = scanState,
                                cachedHosts = partialHosts,
                                useRootMode = settings.useRootMode,
                                onRefreshLan = { vm.refreshRouterAndDevices() },
                                onScanTarget = { target, profile -> vm.startScan(target, profile, navigateToResults = true) }
                            )
                        }

                        composable(Routes.HISTORY) {
                            HistoryScreen(
                                strings = strings,
                                historyState = historyState,
                                diffResult = diffResult,
                                onSelectScan = { item ->
                                    vm.openHistoryReport(item)
                                    navController.navigate(Routes.RESULTS) { launchSingleTop = true }
                                },
                                onDeleteScan = { item -> vm.deleteHistoryItem(item) },
                                onCompareScans = { first, second -> vm.compareHistoryItems(first, second) },
                                onClearDiff = { vm.clearDiff() }
                            )
                        }

                        composable(Routes.TOPOLOGY) {
                            TopologyScreen(
                                strings = strings,
                                report = activeReport,
                                scanState = scanState,
                                cachedHosts = partialHosts,
                                onRefreshLan = { vm.refreshRouterAndDevices() },
                                onScanTarget = { target, profile -> vm.startScan(target, profile, navigateToResults = true) }
                            )
                        }

                        composable(Routes.TOOLS) {
                            NetworkToolsScreen(
                                strings = strings,
                                userAgent = settings.userAgent,
                                defaultTarget = settings.lastTarget,
                                initialToolIndex = requestedToolIndex,
                                useRootMode = settings.useRootMode,
                                dnsProvider = settings.dnsProvider,
                                speedTestPayloadMb = settings.speedTestPayloadMb,
                                wifiAutoRefreshSec = settings.wifiAutoRefreshSec,
                                onScanTarget = { target, profile -> vm.startScan(target, profile, navigateToResults = true) }
                            )
                        }

                        composable(Routes.SETTINGS) {
                            SettingsScreen(
                                strings = strings,
                                settings = settings,
                                userEmail = userEmail,
                                isGuest = isGuest,
                                guestRemainingMillis = guestRemainingMillis,
                                cveCount = cveCount,
                                isSyncingCves = isSyncingCves,
                                rootProbe = rootProbe,
                                onUpdateSettings = { vm.updateSettings(it) },
                                onSyncCveFeed = { vm.syncCveDatabase() },
                                onRequestSignIn = onRequestGoogleSignIn,
                                onToggleRootMode = { enabled -> vm.setRootModeEnabled(enabled) }
                            )
                        }

                        composable(Routes.RESULTS) {
                            val report = activeReport
                            if (report != null) {
                                ResultsScreen(
                                    strings = strings,
                                    report = report,
                                    aiState = aiState,
                                    onRegenerateAi = { angle -> vm.generateAiReport(report, angle) },
                                    onBack = { navController.popBackStack() },
                                    onScanTarget = { target, profile -> vm.startScan(target, profile, navigateToResults = true) }
                                )
                            } else {
                                LaunchedEffect(Unit) {
                                    navController.popBackStack()
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun GuestTrialCountdownBanner(
    remainingMillis: Long,
    onSignInClick: () -> Unit
) {
    val totalSecs = (remainingMillis / 1000L).coerceAtLeast(0L)
    val mins = totalSecs / 60L
    val secs = totalSecs % 60L
    val isUrgent = mins < 5L
    val accent = if (isUrgent) RiskHighOrange else ElectricCyan

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 6.dp)
            .background(accent.copy(alpha = 0.12f), RoundedCornerShape(12.dp))
            .border(1.dp, accent.copy(alpha = 0.55f), RoundedCornerShape(12.dp))
            .padding(horizontal = 12.dp, vertical = 4.dp)
            .testTag("guest_countdown_banner"),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                imageVector = Icons.Default.Timer,
                contentDescription = null,
                tint = accent,
                modifier = Modifier.size(16.dp)
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text = String.format("Guest Mode • %02d:%02d left", mins, secs),
                style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                color = accent,
                fontWeight = FontWeight.SemiBold
            )
        }
        TextButton(
            onClick = onSignInClick,
            modifier = Modifier.testTag("guest_banner_sign_in")
        ) {
            Text("Sign In", style = MaterialTheme.typography.labelLarge, color = accent)
        }
    }
}
