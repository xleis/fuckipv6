package cc.xlei.fuckipv6.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import cc.xlei.fuckipv6.android.bridge.DirectoryEntry
import cc.xlei.fuckipv6.android.bridge.FileTarget
import cc.xlei.fuckipv6.android.contract.SharedContracts
import java.util.Locale

/** Callbacks the File browser needs; keeps the shell signature small. */
data class FileBrowseActions(
    val selectTarget: (FileTarget) -> Unit,
    val openEntry: (DirectoryEntry) -> Unit,
    val up: () -> Unit,
    val loadMore: () -> Unit,
    val refresh: () -> Unit,
    /** Opens the system upload picker; the host owns the launcher. */
    val requestUpload: () -> Unit,
    /** Starts a token download for one file entry; the host owns the save picker. */
    val downloadFile: (DirectoryEntry) -> Unit,
)

/**
 * Read-only File browser for the Android surface.
 *
 * It renders exactly what the node returned: the targets, the current portable
 * path and its entries. It offers download/upload only through callbacks the
 * host supplies, and it never fabricates an entry, a size or a "root" that the
 * node did not report.
 */
@Composable
fun FileBrowseContent(
    contracts: SharedContracts,
    locale: Locale,
    state: FileWorkspaceState,
    onSelectTarget: (FileTarget) -> Unit,
    onOpenEntry: (DirectoryEntry) -> Unit,
    onUp: () -> Unit,
    onLoadMore: () -> Unit,
    onRefresh: () -> Unit,
    actions: FileBrowseActions,
) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Card(
            modifier = Modifier
                .fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    modifier = Modifier.semantics { heading() },
                    text = contracts.i18n.translate(locale, "file.page.target.title"),
                    style = MaterialTheme.typography.titleMedium,
                )
                if (state.targets.isEmpty()) {
                    Text(
                        text = contracts.i18n.translate(locale, "file.page.no_targets.detail"),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    state.targets.forEach { target ->
                        val selected = state.selected?.let {
                            it.peer == target.peer && it.shareId == target.shareId
                        } == true
                        TextButton(
                            onClick = { onSelectTarget(target) },
                        ) {
                            Text(
                                text = if (selected) {
                                    contracts.i18n.translate(locale, "file.page.target.option")
                                        .replace("{network}", target.networkName)
                                        .replace("{peer}", target.peer)
                                } else {
                                    "${target.networkName} · ${target.peer}"
                                },
                            )
                        }
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(
                        onClick = onRefresh,
                    ) {
                        Text(contracts.i18n.translate(locale, "file.page.refresh"))
                    }
                    TextButton(
                        enabled = state.selected != null && !state.loading,
                        onClick = actions.requestUpload,
                    ) {
                        Text(contracts.i18n.translate(locale, "file.page.upload"))
                    }
                }
            }
        }

        Card(
            modifier = Modifier
                .fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = contracts.i18n.translate(locale, "file.page.directory.title"),
                        style = MaterialTheme.typography.titleMedium,
                    )
                    TextButton(
                        enabled = state.canGoUp,
                        onClick = onUp,
                    ) {
                        Text(contracts.i18n.translate(locale, "file.page.up"))
                    }
                }
                Text(
                    text = if (SharedPathNav.isRoot(state.path)) {
                        contracts.i18n.translate(locale, "file.page.root")
                    } else {
                        state.path
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                when {
                    state.loading && state.entries.isEmpty() -> Text(
                        text = contracts.i18n.translate(locale, "file.page.directory.loading"),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    state.errorKey != null -> Text(
                        text = contracts.i18n.translate(locale, state.errorKey),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
                if (!state.loading && state.entries.isEmpty() && state.errorKey == null) {
                    Text(
                        text = contracts.i18n.translate(locale, "file.page.directory.empty"),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                state.entries.forEach { entry ->
                    val name = entry.path.substringAfterLast('/')
                    TextButton(
                        onClick = {
                            if (entry.isDirectory) onOpenEntry(entry) else actions.downloadFile(entry)
                        },
                    ) {
                        Text(
                            text = if (entry.isDirectory) {
                                "📁 $name"
                            } else {
                                contracts.i18n.translate(
                                    locale,
                                    "file.page.directory.entry_size",
                                    mapOf(
                                        "name" to name,
                                        "size" to entry.size.toString(),
                                    ),
                                )
                            },
                        )
                    }
                }
                if (state.truncated) {
                    Text(
                        text = contracts.i18n.translate(locale, "file.page.directory.truncated"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (state.canLoadMore) {
                    TextButton(
                        onClick = onLoadMore,
                    ) {
                        Text(contracts.i18n.translate(locale, "file.page.load_more"))
                    }
                }
            }
        }
    }
}
/**
 * Transfer list summary. It shows only what the node reported: direction,
 * state, progress and the node's stable error code. Bytes are never estimated.
 */
@Composable
fun FileTransferSummary(
    contracts: SharedContracts,
    locale: Locale,
    state: FileTransferState,
) {
    Card(
        modifier = Modifier
            .fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                modifier = Modifier.semantics { heading() },
                text = contracts.i18n.translate(locale, "file.page.download"),
                style = MaterialTheme.typography.titleMedium,
            )
            if (state.transfers.isEmpty()) {
                Text(
                    text = contracts.i18n.translate(locale, "common.no_data"),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            state.transfers.forEach { transfer ->
                val direction = transfer.direction?.let {
                    contracts.i18n.translate(locale, "file.page.transfer.direction.$it")
                } ?: contracts.i18n.translate(locale, "file.page.transfer.direction.unknown")
                val transferState = transfer.state?.let {
                    contracts.i18n.translate(locale, "file.page.transfer.state.$it")
                } ?: contracts.i18n.translate(locale, "common.unknown")
                val progress = contracts.i18n.translate(
                    locale,
                    "file.page.transfer.progress_bytes",
                    mapOf(
                        "transferred" to transfer.transferredBytes.toString(),
                        "total" to transfer.totalBytes.toString(),
                    ),
                )
                Text(
                    text = buildString {
                        append(direction)
                        append(" · ")
                        append(transferState)
                        append(" · ")
                        append(progress)
                        transfer.errorCode?.let {
                            append(" · ")
                            append(
                                contracts.i18n.translate(
                                    locale,
                                    "file.page.transfer.error_summary",
                                    mapOf(
                                        "label" to contracts.i18n.translate(
                                            locale,
                                            "file.page.transfer.error_code",
                                        ),
                                        "code" to it,
                                    ),
                                ),
                            )
                        }
                    },
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            state.errorKey?.let { key ->
                Text(
                    text = contracts.i18n.translate(locale, key),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }
        }
    }
}
