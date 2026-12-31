package cc.xlei.fuckipv6.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import cc.xlei.fuckipv6.android.bridge.MemberDirectoryView
import cc.xlei.fuckipv6.android.bridge.MemberLifecycleSurface
import cc.xlei.fuckipv6.android.bridge.MemberView
import cc.xlei.fuckipv6.android.contract.SharedContracts
import java.util.Locale

/**
 * Member roster section.
 *
 * It renders only what the node's directory returned: identity, the display
 * name the member chose to publish, role, connection and lifecycle state, plus
 * the actions the current viewer may take. No member, action or presence is
 * inferred locally; an unread directory says so.
 */
@Composable
fun MemberListContent(
    contracts: SharedContracts,
    locale: Locale,
    directory: MemberDirectoryView?,
    onRefresh: () -> Unit,
    onLifecycleAction: ((String, MemberView) -> Unit)? = null,
) {
    var pendingAction by remember { mutableStateOf<Pair<String, MemberView>?>(null) }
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
                    modifier = Modifier.semantics { heading() },
                    text = contracts.i18n.translate(locale, "member.section.title"),
                    style = MaterialTheme.typography.titleMedium,
                )
                TextButton(
                    onClick = onRefresh,
                ) {
                    Text(contracts.i18n.translate(locale, "file.page.refresh"))
                }
            }
            Text(
                text = contracts.i18n.translate(locale, "member.section.detail"),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (directory == null) {
                Text(
                    text = contracts.i18n.translate(locale, "member.error.unobserved"),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else if (directory.members.isEmpty()) {
                Text(
                    text = contracts.i18n.translate(locale, "common.no_data"),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                directory.members.forEach { member ->
                    MemberRow(
                        contracts = contracts,
                        locale = locale,
                        member = member,
                        onLifecycleAction = onLifecycleAction?.let { callback ->
                            { action -> pendingAction = action to member }
                        },
                    )
                }
            }
        }
    }
    pendingAction?.let { (action, member) ->
        AlertDialog(
            onDismissRequest = { pendingAction = null },
            title = {
                Text(contracts.i18n.translate(locale, "confirm.change_member_lifecycle.title"))
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(member.displayName ?: member.nodeId)
                    Text(
                        contracts.i18n.translate(locale, "confirm.change_member_lifecycle.consequence"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        pendingAction = null
                        onLifecycleAction?.invoke(action, member)
                    },
                ) {
                    Text(contracts.i18n.translate(locale, "common.confirm_action".replace("{action}", "")))
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingAction = null }) {
                    Text(contracts.i18n.translate(locale, "common.cancel"))
                }
            },
        )
    }
}

@Composable
private fun MemberRow(
    contracts: SharedContracts,
    locale: Locale,
    member: MemberView,
    onLifecycleAction: ((String) -> Unit)?,
) {
    val label = member.displayName ?: member.nodeId
    val roleText = member.role?.let {
        contracts.i18n.translate(locale, "choice.role.$it")
    } ?: contracts.i18n.translate(locale, "common.unknown")
    val statusText = member.status?.let {
        contracts.i18n.translate(locale, "member_directory.lifecycle_state.$it")
    } ?: contracts.i18n.translate(locale, "common.unknown")
    val lifecycleText = member.lifecycleState?.let {
        contracts.i18n.translate(locale, "member_directory.lifecycle_state.$it")
    } ?: contracts.i18n.translate(locale, "common.unknown")
    Column(
        modifier = Modifier
            .fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Text(text = label, style = MaterialTheme.typography.bodyLarge)
        Text(
            text = "$roleText · $statusText",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            text = contracts.i18n.translate(locale, "member.row.lifecycle") +
                "：" + lifecycleText +
                " · " + contracts.i18n.translate(locale, "member.row.actions") +
                "：" + member.availableActions.size,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        val actions = member.availableActions.filter { it in MemberLifecycleSurface.ACTIONS }
        if (actions.isNotEmpty() && onLifecycleAction != null) {
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                actions.forEach { action ->
                    TextButton(
                        onClick = { onLifecycleAction(action) },
                    ) {
                        Text(
                            contracts.i18n.translate(locale, "choice.member_lifecycle.$action"),
                            style = MaterialTheme.typography.labelMedium,
                        )
                    }
                }
            }
        }
    }
}
