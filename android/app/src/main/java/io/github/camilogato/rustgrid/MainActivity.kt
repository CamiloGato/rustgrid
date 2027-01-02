package io.github.camilogato.rustgrid

import android.os.Bundle
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.graphics.Color
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.activity.compose.setContent
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import uniffi.rustgrid_mobile.ResultTable

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge(SystemBarStyle.light(Color.TRANSPARENT, Color.TRANSPARENT))
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= 33) setRecentsScreenshotEnabled(false)
        setContent {
            val vm: AppViewModel = viewModel(factory = object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST") override fun <T : ViewModel> create(modelClass: Class<T>): T {
                    val prefs = applicationContext.getSharedPreferences("rustgrid", Context.MODE_PRIVATE)
                    return AppViewModel(
                        NativeBackend(applicationContext),
                        PreferencesStorage(prefs, SecureStore()),
                        applicationContext.filesDir.absolutePath,
                        applicationContext.getString(R.string.password_decrypt_error),
                        applicationContext.getString(R.string.key_decrypt_error),
                        applicationContext.getString(R.string.cancelled),
                        applicationContext.getString(R.string.invalid_port),
                        applicationContext.getString(R.string.invalid_ssh_port),
                    ) as T
                }
            })
            MaterialTheme { RustGridScreen(vm) }
        }
    }
}

@Composable private fun RustGridScreen(vm: AppViewModel) {
    val s = vm.state
    val ctx = LocalContext.current
    var selectedCell by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(s.sshHost, s.sshPort, s.sshUser, s.engineId, s.dbHost, s.dbPort, s.dbUser, s.database, s.readOnly, s.savePassword) {
        if (s.configLoaded) vm.saveCurrentConfig()
    }
    if (s.screen == "workspace") BackHandler { vm.disconnect() }
    if (s.keyDialog) AlertDialog(onDismissRequest = { if (!s.changedKey) s.keyDialog = false }, title = { Text(stringResource(if (s.changedKey) R.string.host_changed else R.string.host_unknown)) }, text = { Text(stringResource(if (s.changedKey) R.string.host_changed_body else R.string.host_unknown_body, s.sshHost, s.fingerprint)) }, confirmButton = { if (s.changedKey) TextButton(onClick = { s.keyDialog = false }) { Text(stringResource(R.string.close)) } else TextButton(onClick = { vm.trustAndConnect() }) { Text(stringResource(R.string.trust)) } }, dismissButton = { if (!s.changedKey) TextButton(onClick = { s.keyDialog = false }) { Text(stringResource(R.string.cancel)) } })
    if (s.readOnlyPrompt) AlertDialog(onDismissRequest = { s.readOnlyPrompt = false }, title = { Text(stringResource(R.string.write_confirm_title)) }, text = { Text(stringResource(R.string.write_confirm_body)) }, confirmButton = { TextButton(onClick = vm::confirmReadOnlyOff) { Text(stringResource(R.string.continue_label)) } }, dismissButton = { TextButton(onClick = { s.readOnlyPrompt = false }) { Text(stringResource(R.string.cancel)) } })
    selectedCell?.let { value -> AlertDialog(onDismissRequest = { selectedCell = null }, title = { Text(stringResource(R.string.cell_value)) }, text = { Text(value, fontFamily = FontFamily.Monospace, modifier = Modifier.heightIn(max = 300.dp).verticalScroll(rememberScrollState())) }, confirmButton = { val clip = LocalClipboardManager.current; TextButton(onClick = { copySensitive(ctx, value); selectedCell = null }) { Text(stringResource(R.string.copy)) } }, dismissButton = { TextButton(onClick = { selectedCell = null }) { Text(stringResource(R.string.close)) } }) }
    Column(Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing).padding(horizontal = 16.dp)) {
        Text(stringResource(R.string.app_name), style = MaterialTheme.typography.headlineSmall, modifier = Modifier.padding(vertical = 10.dp))
        // The error panel below must keep its place, so the screen takes only what is left.
        Box(Modifier.weight(1f)) {
            if (s.screen == "workspace") Workspace(s, vm) { selectedCell = it }
            else ConnectionForm(s, vm)
        }
        if (s.error.isNotBlank()) ErrorPanel(s.error)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable private fun ConnectionForm(s: AppState, vm: AppViewModel) {
    val ctx = LocalContext.current
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(stringResource(R.string.ssh_section), style = MaterialTheme.typography.titleMedium)
        Field(stringResource(R.string.ssh_host), s.sshHost, { s.sshHost = it })
        Field(stringResource(R.string.port), s.sshPort, { s.sshPort = it }, numeric = true)
        Field(stringResource(R.string.username), s.sshUser, { s.sshUser = it })
        Text(stringResource(R.string.public_key_help), style = MaterialTheme.typography.bodySmall)
        Text(s.publicKey, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
        val shareLabel = stringResource(R.string.share)
        Row { TextButton(onClick = { copySensitive(ctx, s.publicKey) }) { Text(stringResource(R.string.copy)) }; TextButton(onClick = { val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, s.publicKey); ctx.startActivity(Intent.createChooser(send, shareLabel)) }) { Text(stringResource(R.string.share)) } }
        HorizontalDivider(); Text(stringResource(R.string.database_section), style = MaterialTheme.typography.titleMedium)
        var expanded by remember { mutableStateOf(false) }
        ExposedDropdownMenuBox(expanded = expanded, onExpandedChange = { expanded = !expanded }) {
            OutlinedTextField(s.engines.firstOrNull { it.id == s.engineId }?.name.orEmpty(), {}, readOnly = true, label = { Text(stringResource(R.string.engine)) }, modifier = Modifier.menuAnchor(ExposedDropdownMenuAnchorType.PrimaryNotEditable).fillMaxWidth())
            ExposedDropdownMenu(expanded, onDismissRequest = { expanded = false }) { s.engines.forEach { engine -> DropdownMenuItem(text = { Text(engine.name) }, onClick = { s.engineId = engine.id; s.dbPort = engine.defaultPort.toString(); expanded = false }) } }
        }
        val selectedEngine = s.engines.firstOrNull { it.id == s.engineId }
        if (selectedEngine?.fileBased != true) {
            Field(stringResource(R.string.db_host), s.dbHost, { s.dbHost = it })
            Field(stringResource(R.string.port), s.dbPort, { s.dbPort = it }, numeric = true)
            Field(stringResource(R.string.username), s.dbUser, { s.dbUser = it })
            OutlinedTextField(s.password, { s.password = it }, label = { Text(stringResource(R.string.password)) }, visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth(), singleLine = true)
        }
        Field(stringResource(if (selectedEngine?.fileBased == true) R.string.remote_file_path else R.string.database_optional), s.database, { s.database = it })
        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) { Text(stringResource(R.string.save_password), Modifier.weight(1f)); Switch(checked = s.savePassword, enabled = selectedEngine?.fileBased != true, onCheckedChange = vm::setSavePassword) }
        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) { Text(stringResource(R.string.read_only), Modifier.weight(1f)); Switch(checked = s.readOnly, onCheckedChange = { if (!it) s.readOnlyPrompt = true else s.readOnly = true }) }
        if (s.keyRecovery) OutlinedButton(onClick = vm::regenerateKey, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.generate_new_key)) }
        if (s.connecting) {
            LinearProgressIndicator(Modifier.fillMaxWidth())
            OutlinedButton(onClick = vm::cancelConnect, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.cancel)) }
        } else Button(onClick = { vm.connect() }, modifier = Modifier.fillMaxWidth(), enabled = s.engines.isNotEmpty() && s.sshHost.isNotBlank() && s.sshUser.isNotBlank()) { Text(stringResource(R.string.connect)) }
    }
}

@Composable private fun Workspace(s: AppState, vm: AppViewModel, onCell: (String) -> Unit) {
    BoxWithConstraints(Modifier.fillMaxSize()) {
    val compact = maxHeight < 700.dp
    Column(Modifier.fillMaxSize()) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            var dbMenu by remember { mutableStateOf(false) }
            Box { OutlinedButton(onClick = { dbMenu = true }) { Text(s.selectedDatabase.ifBlank { stringResource(R.string.choose_database) }) }; DropdownMenu(dbMenu, { dbMenu = false }) { s.databases.forEach { db -> DropdownMenuItem(text = { Text(db) }, onClick = { s.selectedDatabase = db; s.database = db; dbMenu = false; vm.loadTables(db) }) } } }
            OutlinedButton(onClick = { s.openTables = !s.openTables }) { Text(stringResource(if (s.openTables) R.string.hide_tables else R.string.show_tables)) }
            TextButton(onClick = vm::disconnect) { Text(stringResource(R.string.disconnect)) }
        }
        if (s.openTables) Column(Modifier.heightIn(max = if (compact) 95.dp else 145.dp).verticalScroll(rememberScrollState())) { s.tables.forEach { table -> TextButton(onClick = { vm.loadTablePage(s.selectedDatabase, table.name) }) { Text(table.name) } } }
        OutlinedTextField(s.sql, { s.sql = it }, label = { Text(stringResource(R.string.sql)) }, modifier = Modifier.fillMaxWidth().height(if (compact) 96.dp else 132.dp), textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace), keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrect = false))
        s.tableRows?.let { table ->
            Text(pluralStringResource(R.plurals.table_rows, table.rows.size, s.displayedTable, table.rows.size), style = MaterialTheme.typography.labelSmall)
            if (table.truncated) TextButton(onClick = { vm.loadTablePage(s.selectedDatabase, s.displayedTable, append = true) }, enabled = !s.tableLoading) { Text(stringResource(R.string.load_more)) }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(vertical = 4.dp)) { Button(onClick = vm::runQuery, enabled = !s.running) { Text(stringResource(R.string.run)) }; OutlinedButton(onClick = vm::cancelQuery, enabled = s.running) { Text(stringResource(R.string.cancel)) } }
        if (s.results.size > 1) ScrollableTabRow(selectedTabIndex = s.selectedResult) { s.results.forEachIndexed { i, _ -> Tab(selected = i == s.selectedResult, onClick = { s.selectedResult = i }, text = { Text(stringResource(R.string.result_n, i + 1)) }) } }
        val visibleResult = s.results.getOrNull(s.selectedResult) ?: s.tableRows.takeIf { s.results.isEmpty() }
        visibleResult?.let { ResultGrid(it, onCell, Modifier.weight(1f), isQuery = s.results.isNotEmpty()) }
    }
    }
}

@Composable private fun ResultGrid(table: ResultTable, onCell: (String) -> Unit, modifier: Modifier, isQuery: Boolean) {
    Column(modifier.fillMaxSize()) {
        if (isQuery && table.truncated) Text(stringResource(R.string.truncated), color = MaterialTheme.colorScheme.error)
        if (isQuery) Text(stringResource(R.string.rows_affected, table.rowsAffected.toString()), style = MaterialTheme.typography.labelSmall)
        val scroll = rememberScrollState()
        Row(Modifier.horizontalScroll(scroll)) { table.columns.forEach { Text(it, Modifier.width(150.dp).padding(8.dp), style = MaterialTheme.typography.labelLarge) } }
        HorizontalDivider()
        LazyColumn(Modifier.weight(1f).horizontalScroll(scroll)) {
            items(table.rows) { row -> Row { row.forEach { value -> TextButton(onClick = { onCell(value ?: "NULL") }, modifier = Modifier.width(150.dp)) { Text(value ?: stringResource(R.string.null_value), maxLines = 2, color = if (value == null) MaterialTheme.colorScheme.outline else MaterialTheme.colorScheme.onSurface) } } } }
        }
    }
}

@Composable private fun Field(label: String, value: String, update: (String) -> Unit, numeric: Boolean = false) {
    OutlinedTextField(value, update, label = { Text(label) }, modifier = Modifier.fillMaxWidth(), singleLine = true, keyboardOptions = KeyboardOptions(keyboardType = if (numeric) KeyboardType.Number else KeyboardType.Text, capitalization = KeyboardCapitalization.None, autoCorrect = false))
}
@Composable private fun ErrorPanel(message: String) { val clipboard = LocalClipboardManager.current; Column(Modifier.fillMaxWidth().padding(vertical = 8.dp)) { Text(message, color = MaterialTheme.colorScheme.error); TextButton(onClick = { clipboard.setText(AnnotatedString(message)) }) { Text(stringResource(R.string.copy_error)) } } }

private fun copySensitive(context: Context, value: String) {
    val manager = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    val clip = ClipData.newPlainText(context.getString(R.string.cell_value), value)
    if (android.os.Build.VERSION.SDK_INT >= 33) {
        val extras = android.os.PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
        clip.description.extras = extras
    }
    manager.setPrimaryClip(clip)
}
