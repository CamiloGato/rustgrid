package io.github.camilogato.rustgrid

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import java.util.Locale

@Composable
fun RustGridScreens(vm: AppViewModel) {
    val s = vm.state
    val context = LocalContext.current
    var deleteTarget by remember { mutableStateOf<ConnectionConfig?>(null) }
    var disconnectPrompt by remember { mutableStateOf(false) }
    var cellValue by remember { mutableStateOf<String?>(null) }
    // Dialogs handle back themselves; on the list, back leaves the application.
    BackHandler(enabled = s.screen != AppScreen.CONNECTIONS) {
        when {
            s.screen == AppScreen.WORKSPACE && s.displayedTable.isNotBlank() -> vm.closeTable()
            s.screen == AppScreen.WORKSPACE -> disconnectPrompt = true
            s.screen == AppScreen.EDIT_CONNECTION || s.screen == AppScreen.PHONE_KEY -> s.screen = AppScreen.CONNECTIONS
        }
    }
    Scaffold { padding ->
        Column(Modifier.fillMaxSize().padding(padding).consumeWindowInsets(padding).imePadding().padding(horizontal = 16.dp)) {
            if (s.screen == AppScreen.CONNECTIONS) Text("RustGrid", style = MaterialTheme.typography.headlineSmall, modifier = Modifier.padding(vertical = 8.dp))
            if (s.error.isNotBlank()) SelectionContainer {
                Text(
                    s.error,
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.padding(bottom = 8.dp).heightIn(max = 120.dp).verticalScroll(rememberScrollState()),
                )
            }
            when (s.screen) {
                AppScreen.CONNECTIONS -> ConnectionList(vm, Modifier.weight(1f), delete = { deleteTarget = it })
                AppScreen.EDIT_CONNECTION -> ConnectionEditor(vm, Modifier.weight(1f))
                AppScreen.PHONE_KEY -> PhoneKeyScreen(vm, Modifier.weight(1f))
                AppScreen.WORKSPACE -> WorkspaceScreen(vm, onCell = { cellValue = it }, modifier = Modifier.weight(1f))
            }
        }
    }
    deleteTarget?.let { target ->
        AlertDialog(onDismissRequest = { deleteTarget = null }, title = { Text(stringResource(R.string.delete_connection)) },
            text = { Text(stringResource(R.string.delete_connection_body, target.name)) },
            confirmButton = { TextButton(onClick = { vm.delete(target); deleteTarget = null }) { Text(stringResource(R.string.delete)) } },
            dismissButton = { TextButton(onClick = { deleteTarget = null }) { Text(stringResource(R.string.cancel)) } })
    }
    if (disconnectPrompt) AlertDialog(onDismissRequest = { disconnectPrompt = false }, title = { Text(stringResource(R.string.disconnect)) },
        text = { Text(stringResource(R.string.disconnect_confirm)) },
        confirmButton = { TextButton(onClick = { disconnectPrompt = false; vm.disconnect() }) { Text(stringResource(R.string.disconnect)) } },
        dismissButton = { TextButton(onClick = { disconnectPrompt = false }) { Text(stringResource(R.string.cancel)) } })
    if (s.passwordPrompt) AlertDialog(onDismissRequest = { s.passwordPrompt = false }, title = { Text(stringResource(R.string.password_required)) },
        text = { OutlinedTextField(s.password, { s.password = it }, label = { Text(stringResource(R.string.password)) }, visualTransformation = PasswordVisualTransformation(), singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false)) },
        confirmButton = { TextButton(onClick = vm::submitPassword) { Text(stringResource(R.string.connect)) } },
        dismissButton = { TextButton(onClick = { s.passwordPrompt = false }) { Text(stringResource(R.string.cancel)) } })
    if (s.keyDialog) AlertDialog(onDismissRequest = { if (!s.changedKey) s.keyDialog = false }, title = { Text(stringResource(if (s.changedKey) R.string.host_changed else R.string.host_unknown)) },
        text = { Text(stringResource(if (s.changedKey) R.string.host_changed_body else R.string.host_unknown_body, s.editing.sshHost, s.fingerprint)) },
        confirmButton = { if (s.changedKey) TextButton(onClick = { s.keyDialog = false }) { Text(stringResource(R.string.close)) } else TextButton(onClick = vm::trustAndConnect) { Text(stringResource(R.string.trust)) } },
        dismissButton = { if (!s.changedKey) TextButton(onClick = { s.keyDialog = false }) { Text(stringResource(R.string.cancel)) } })
    if (s.readOnlyPrompt) AlertDialog(onDismissRequest = { s.readOnlyPrompt = false }, title = { Text(stringResource(R.string.write_confirm_title)) },
        text = { Text(stringResource(R.string.write_confirm_body)) }, confirmButton = { TextButton(onClick = vm::confirmReadOnlyOff) { Text(stringResource(R.string.continue_label)) } },
        dismissButton = { TextButton(onClick = { s.readOnlyPrompt = false }) { Text(stringResource(R.string.cancel)) } })
    cellValue?.let { value -> AlertDialog(onDismissRequest = { cellValue = null }, title = { Text(stringResource(R.string.cell_value)) },
        text = { Text(value, fontFamily = FontFamily.Monospace, modifier = Modifier.heightIn(max = 300.dp).verticalScroll(rememberScrollState())) },
        confirmButton = { TextButton(onClick = { copyValue(value, context); cellValue = null }) { Text(stringResource(R.string.copy)) } },
        dismissButton = { TextButton(onClick = { cellValue = null }) { Text(stringResource(R.string.close)) } }) }
}

@Composable private fun ConnectionList(vm: AppViewModel, modifier: Modifier, delete: (ConnectionConfig) -> Unit) {
    val s = vm.state
    Column(modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { vm.edit() }, enabled = !s.connecting) { Text(stringResource(R.string.add_connection)) }
            OutlinedButton(onClick = { s.screen = AppScreen.PHONE_KEY }, enabled = !s.connecting) { Text(stringResource(R.string.phone_key)) }
        }
        if (s.connecting) {
            val p = s.installProgress
            if (p == null || p.second == 0uL) LinearProgressIndicator(Modifier.fillMaxWidth()) else {
                val ratio = (p.first.toDouble() / p.second.toDouble()).toFloat().coerceIn(0f, 1f)
                LinearProgressIndicator(progress = { ratio }, modifier = Modifier.fillMaxWidth())
                Text(stringResource(R.string.installing_server, p.first.toMegabytes(), p.second.toMegabytes()))
            }
            OutlinedButton(onClick = vm::cancelConnect) { Text(stringResource(R.string.cancel)) }
        }
        s.connections.forEach { config ->
            val engine = s.engines.firstOrNull { it.id == config.engineId }?.name ?: config.engineId
            androidx.compose.material3.Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(config.name, style = MaterialTheme.typography.titleMedium)
                    Text("$engine · ${config.sshUser}@${config.sshHost}:${config.sshPort}")
                    if (config.readOnly) Text(stringResource(R.string.read_only))
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        Button(onClick = { vm.beginConnect(config) }, enabled = !s.connecting) { Text(stringResource(R.string.connect)) }
                        TextButton(onClick = { vm.edit(config) }, enabled = !s.connecting) { Text(stringResource(R.string.edit)) }
                        TextButton(onClick = { vm.duplicate(config) }, enabled = !s.connecting) { Text(stringResource(R.string.duplicate)) }
                        TextButton(onClick = { delete(config) }, enabled = !s.connecting) { Text(stringResource(R.string.delete)) }
                    }
                }
            }
        }
    }
}

@Composable private fun ConnectionEditor(vm: AppViewModel, modifier: Modifier) {
    val s = vm.state
    val c = s.editing
    Column(modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(stringResource(R.string.connection_details), style = MaterialTheme.typography.titleLarge)
        EntryField(stringResource(R.string.connection_name), c.name) { s.editing = c.copy(name = it) }
        EntryField(stringResource(R.string.ssh_host), c.sshHost) { s.editing = c.copy(sshHost = it) }
        EntryField(stringResource(R.string.port), c.sshPort, true) { s.editing = c.copy(sshPort = it) }
        EntryField(stringResource(R.string.username), c.sshUser) { s.editing = c.copy(sshUser = it) }
        var engineMenu by remember { mutableStateOf(false) }
        androidx.compose.foundation.layout.Box {
            OutlinedButton(onClick = { engineMenu = true }, modifier = Modifier.fillMaxWidth()) { Text(s.engines.firstOrNull { it.id == c.engineId }?.name ?: stringResource(R.string.engine)) }
            DropdownMenu(engineMenu, { engineMenu = false }) { s.engines.forEach { e -> DropdownMenuItem(text = { Text(e.name) }, onClick = { s.editing = c.copy(engineId = e.id, dbPort = e.defaultPort.toString()); engineMenu = false }) } }
        }
        val engine = s.engines.firstOrNull { it.id == c.engineId }
        if (engine?.fileBased != true) {
            EntryField(stringResource(R.string.db_host), c.dbHost) { s.editing = c.copy(dbHost = it) }
            EntryField(stringResource(R.string.port), c.dbPort, true) { s.editing = c.copy(dbPort = it) }
            EntryField(stringResource(R.string.username), c.dbUser) { s.editing = c.copy(dbUser = it) }
            Row(verticalAlignment = Alignment.CenterVertically) { Checkbox(c.savePassword, { s.editing = c.copy(savePassword = it) }); Text(stringResource(R.string.save_password)) }
        }
        EntryField(stringResource(if (engine?.fileBased == true) R.string.remote_file_path else R.string.database_optional), c.database) { s.editing = c.copy(database = it) }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(c.readOnly, { if (!it) s.readOnlyPrompt = true else s.editing = c.copy(readOnly = true) }); Text(stringResource(R.string.read_only))
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = vm::saveEditing) { Text(stringResource(R.string.save)) }
            OutlinedButton(onClick = { s.screen = AppScreen.CONNECTIONS }) { Text(stringResource(R.string.cancel)) }
        }
    }
}

@Composable private fun PhoneKeyScreen(vm: AppViewModel, modifier: Modifier) {
    val context = LocalContext.current
    Column(modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text(stringResource(R.string.phone_key), style = MaterialTheme.typography.titleLarge)
        Text(stringResource(R.string.authorized_keys_explanation))
        Text(vm.state.publicKey, fontFamily = FontFamily.Monospace)
        Button(onClick = { copyValue(vm.state.publicKey, context) }) { Text(stringResource(R.string.copy)) }
        if (vm.state.keyRecovery) OutlinedButton(onClick = vm::regenerateKey) { Text(stringResource(R.string.generate_new_key)) }
    }
}

@Composable private fun EntryField(label: String, value: String, numeric: Boolean = false, update: (String) -> Unit) {
    OutlinedTextField(value, update, label = { Text(label) }, modifier = Modifier.fillMaxWidth(), singleLine = true,
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = if (numeric) KeyboardType.Number else KeyboardType.Text))
}

private fun ULong.toMegabytes() = String.format(Locale.ROOT, "%.1f", toDouble() / 1_000_000.0)
private fun copyValue(value: String, context: Context) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    clipboard.setPrimaryClip(ClipData.newPlainText("RustGrid", value))
}
