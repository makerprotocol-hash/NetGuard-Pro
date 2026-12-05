package com.example.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CloudDone
import androidx.compose.material.icons.filled.CompareArrows
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SwipeToDismissBox
import androidx.compose.material3.SwipeToDismissBoxValue
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberSwipeToDismissBoxState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.example.model.RiskLevel
import com.example.model.ScanDiffResult
import com.example.ui.AppStrings
import com.example.ui.HistoryUiState
import com.example.ui.ScanHistoryItem
import com.example.ui.components.RiskLevelBadge
import com.example.ui.components.riskColorForScore
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.RiskCriticalRed
import com.example.ui.theme.RiskLowGreen
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HistoryScreen(
    strings: AppStrings,
    historyState: HistoryUiState,
    diffResult: ScanDiffResult?,
    onSelectScan: (ScanHistoryItem) -> Unit,
    onDeleteScan: (ScanHistoryItem) -> Unit,
    onCompareScans: (ScanHistoryItem, ScanHistoryItem) -> Unit,
    onClearDiff: () -> Unit,
    modifier: Modifier = Modifier
) {
    var compareMode by remember { mutableStateOf(false) }
    val selectedIds = remember { mutableStateListOf<String>() }
    var searchQuery by remember { mutableStateOf("") }
    var riskFilter by remember { mutableStateOf("ALL") }
    var pendingDeleteItem by remember { mutableStateOf<ScanHistoryItem?>(null) }
    val sdf = remember { SimpleDateFormat("MMM dd, HH:mm", Locale.US) }

    LaunchedEffect(historyState) {
        if (historyState is HistoryUiState.Success) {
            val validIds = historyState.items.map { it.id }.toSet()
            selectedIds.removeAll { it !in validIds }
        }
    }

    Box(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        contentAlignment = Alignment.TopCenter
    ) {
        Column(modifier = Modifier.widthIn(max = 680.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = strings.historyTitle,
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold
                )
                OutlinedButton(
                    onClick = {
                        compareMode = !compareMode
                        selectedIds.clear()
                    },
                    modifier = Modifier.testTag("compare_mode_button")
                ) {
                    Icon(Icons.Default.CompareArrows, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(if (compareMode) strings.cancelCompare else strings.compareScans)
                }
            }

            if (historyState is HistoryUiState.Success && historyState.items.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    placeholder = { Text("Search target, profile, or findings...") },
                    leadingIcon = { Icon(Icons.Default.Search, contentDescription = null, tint = ElectricCyan) },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("history_search_input")
                )
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    listOf(
                        "ALL" to "All (${historyState.items.size})",
                        "HIGH_CRIT" to "High / Critical",
                        "MEDIUM" to "Medium",
                        "LOW" to "Low"
                    ).forEach { (key, label) ->
                        FilterChip(
                            selected = riskFilter == key,
                            onClick = { riskFilter = key },
                            label = { Text(label) },
                            modifier = Modifier.testTag("history_filter_$key")
                        )
                    }
                }
            }

            if (compareMode && historyState is HistoryUiState.Success) {
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "Select 2 scans (${selectedIds.size}/2)",
                        style = MaterialTheme.typography.bodySmall,
                        color = ElectricCyan
                    )
                    Button(
                        enabled = selectedIds.size == 2,
                        onClick = {
                            val first = historyState.items.firstOrNull { it.id == selectedIds[0] }
                            val second = historyState.items.firstOrNull { it.id == selectedIds[1] }
                            if (first != null && second != null) {
                                onCompareScans(first, second)
                            }
                        },
                        modifier = Modifier.testTag("run_compare_button")
                    ) {
                        Text(strings.viewDiff)
                    }
                }
            }

            Spacer(Modifier.height(10.dp))

            when (historyState) {
                is HistoryUiState.Loading -> {
                    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                        CircularProgressIndicator(color = ElectricCyan)
                    }
                }
                is HistoryUiState.Error -> {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = RiskCriticalRed.copy(alpha = 0.14f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = historyState.message,
                            color = RiskCriticalRed,
                            modifier = Modifier.padding(16.dp)
                        )
                    }
                }
                is HistoryUiState.Success -> {
                    val filteredItems = remember(historyState.items, searchQuery, riskFilter) {
                        val q = searchQuery.trim()
                        historyState.items.filter { item ->
                            val matchesFilter = when (riskFilter) {
                                "HIGH_CRIT" -> item.riskLevel == RiskLevel.HIGH || item.riskLevel == RiskLevel.CRITICAL
                                "MEDIUM" -> item.riskLevel == RiskLevel.MEDIUM
                                "LOW" -> item.riskLevel == RiskLevel.LOW
                                else -> true
                            }
                            val matchesQuery = q.isBlank() ||
                                item.target.contains(q, ignoreCase = true) ||
                                item.profile.contains(q, ignoreCase = true) ||
                                item.summary.contains(q, ignoreCase = true)
                            matchesFilter && matchesQuery
                        }
                    }

                    if (filteredItems.isEmpty()) {
                        Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Icon(
                                    Icons.Default.History,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(54.dp)
                                )
                                Spacer(Modifier.height(12.dp))
                                Text(
                                    text = if (historyState.items.isEmpty()) strings.emptyHistory else "No scans match current filter.",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    textAlign = TextAlign.Center
                                )
                            }
                        }
                    } else {
                        LazyColumn(
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                            modifier = Modifier.fillMaxSize()
                        ) {
                            items(filteredItems, key = { it.id }) { item ->
                                val dismissState = rememberSwipeToDismissBoxState(
                                    confirmValueChange = { value ->
                                        if (value == SwipeToDismissBoxValue.EndToStart) {
                                            pendingDeleteItem = item
                                        }
                                        false
                                    }
                                )

                                SwipeToDismissBox(
                                    state = dismissState,
                                    enableDismissFromStartToEnd = false,
                                    backgroundContent = {
                                        Box(
                                            modifier = Modifier
                                                .fillMaxSize()
                                                .background(RiskCriticalRed.copy(alpha = 0.2f), RoundedCornerShape(14.dp))
                                                .padding(horizontal = 20.dp),
                                            contentAlignment = Alignment.CenterEnd
                                        ) {
                                            Icon(Icons.Default.Delete, contentDescription = "Delete scan", tint = RiskCriticalRed)
                                        }
                                    }
                                ) {
                                    val isChecked = item.id in selectedIds
                                    Card(
                                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                                        shape = RoundedCornerShape(14.dp),
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .border(
                                                width = if (isChecked) 1.5.dp else 1.dp,
                                                color = if (isChecked) ElectricCyan else MaterialTheme.colorScheme.outline,
                                                shape = RoundedCornerShape(14.dp)
                                            )
                                            .clickable {
                                                if (compareMode) {
                                                    if (isChecked) selectedIds.remove(item.id)
                                                    else if (selectedIds.size < 2) selectedIds.add(item.id)
                                                } else {
                                                    onSelectScan(item)
                                                }
                                            }
                                            .testTag("history_item_${item.id}")
                                    ) {
                                        Row(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .padding(14.dp),
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            if (compareMode) {
                                                Checkbox(
                                                    checked = isChecked,
                                                    onCheckedChange = { checked ->
                                                        if (checked && selectedIds.size < 2) selectedIds.add(item.id)
                                                        else selectedIds.remove(item.id)
                                                    }
                                                )
                                                Spacer(Modifier.width(6.dp))
                                            }
                                            Column(modifier = Modifier.weight(1f)) {
                                                Row(verticalAlignment = Alignment.CenterVertically) {
                                                    Text(
                                                        text = item.target,
                                                        style = MaterialTheme.typography.titleMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                                                        fontWeight = FontWeight.Bold
                                                    )
                                                    Spacer(Modifier.width(8.dp))
                                                    Icon(
                                                        imageVector = if (item.syncedToCloud) Icons.Default.CloudDone else Icons.Default.PhoneAndroid,
                                                        contentDescription = if (item.syncedToCloud) "Synced to cloud" else "Local cache",
                                                        tint = if (item.syncedToCloud) ElectricCyan else MaterialTheme.colorScheme.onSurfaceVariant,
                                                        modifier = Modifier.size(15.dp)
                                                    )
                                                }
                                                Text(
                                                    text = "${sdf.format(Date(item.timestampMillis))} • ${item.profile} • ${item.openPortsCount} open",
                                                    style = MaterialTheme.typography.bodySmall,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                                )
                                                if (item.summary.isNotBlank()) {
                                                    Text(
                                                        text = item.summary,
                                                        style = MaterialTheme.typography.bodySmall,
                                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                        maxLines = 1
                                                    )
                                                }
                                            }
                                            Column(horizontalAlignment = Alignment.End) {
                                                Text(
                                                    text = "${item.threatScore}",
                                                    style = MaterialTheme.typography.titleLarge,
                                                    color = riskColorForScore(item.threatScore),
                                                    fontWeight = FontWeight.Bold
                                                )
                                                RiskLevelBadge(riskLevel = item.riskLevel)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    pendingDeleteItem?.let { itemToDelete ->
        AlertDialog(
            onDismissRequest = { pendingDeleteItem = null },
            title = { Text("Delete Scan Record?") },
            text = {
                Text(
                    text = "Remove audit for ${itemToDelete.target} (${itemToDelete.profile}) from local history and cloud sync?",
                    style = MaterialTheme.typography.bodySmall
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        selectedIds.remove(itemToDelete.id)
                        onDeleteScan(itemToDelete)
                        pendingDeleteItem = null
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = RiskCriticalRed),
                    modifier = Modifier.testTag("confirm_delete_scan_button")
                ) {
                    Text("Delete")
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingDeleteItem = null }) {
                    Text("Cancel")
                }
            },
            modifier = Modifier.testTag("delete_confirm_dialog")
        )
    }

    if (diffResult != null) {
        ScanDiffDialog(diff = diffResult, onDismiss = onClearDiff)
    }
}

@Composable
private fun ScanDiffDialog(
    diff: ScanDiffResult,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Scan Comparison Diff") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "${diff.olderTarget} -> ${diff.newerTarget}",
                    style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily)
                )
                val deltaColor = when {
                    diff.scoreDelta > 0 -> RiskCriticalRed
                    diff.scoreDelta < 0 -> RiskLowGreen
                    else -> MaterialTheme.colorScheme.onSurface
                }
                val sign = if (diff.scoreDelta > 0) "+" else ""
                Text(
                    text = "Threat Score Delta: $sign${diff.scoreDelta}",
                    color = deltaColor,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "New Open Ports: ${diff.newOpenPorts.ifEmpty { listOf("None") }.joinToString()}",
                    style = MaterialTheme.typography.bodySmall
                )
                Text(
                    text = "Closed Ports: ${diff.closedPorts.ifEmpty { listOf("None") }.joinToString()}",
                    style = MaterialTheme.typography.bodySmall
                )
                Text(
                    text = "New CVEs: ${diff.newCves.ifEmpty { listOf("None") }.joinToString()}",
                    style = MaterialTheme.typography.bodySmall
                )
                if (diff.headerChanges.isNotEmpty()) {
                    Text(
                        text = "Header Changes:\n${diff.headerChanges.joinToString("\n")}",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("Close")
            }
        }
    )
}
