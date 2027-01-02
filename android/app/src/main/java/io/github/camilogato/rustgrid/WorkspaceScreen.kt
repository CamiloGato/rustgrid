package io.github.camilogato.rustgrid

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.ScrollableTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import uniffi.rustgrid_mobile.ResultTable

@Composable
fun WorkspaceScreen(vm: AppViewModel, onCell: (String) -> Unit, modifier: Modifier = Modifier) {
    val s = vm.state
    var activeTab by rememberSaveable { mutableStateOf(false) }
    BoxWithConstraints(modifier.fillMaxSize()) {
        val wide = maxWidth >= 600.dp
        Column(Modifier.fillMaxSize()) {
            var dbMenu by remember { mutableStateOf(false) }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                androidx.compose.foundation.layout.Box(Modifier.weight(1f)) {
                    OutlinedButton(onClick = { dbMenu = true }, modifier = Modifier.fillMaxWidth()) { Text(s.selectedDatabase.ifBlank { stringResource(R.string.choose_database) }) }
                    DropdownMenu(dbMenu, { dbMenu = false }) { s.databases.forEach { database -> DropdownMenuItem(text = { Text(database) }, onClick = { s.selectedDatabase = database; dbMenu = false; vm.loadTables(database) }) } }
                }
                TextButton(onClick = { vm.disconnect() }) { Text(stringResource(R.string.disconnect)) }
            }
            PrimaryTabRow(selectedTabIndex = if (activeTab) 1 else 0) {
                Tab(selected = !activeTab, onClick = { activeTab = false }, text = { Text(stringResource(R.string.tables_tab)) })
                Tab(selected = activeTab, onClick = { activeTab = true }, text = { Text(stringResource(R.string.sql)) })
            }
            if (activeTab) SqlPane(vm, onCell, Modifier.weight(1f))
            else if (wide) Row(Modifier.weight(1f), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TableList(vm, Modifier.weight(0.32f))
                DataPane(vm, onCell, Modifier.weight(0.68f))
            } else if (s.tableRows == null) TableList(vm, Modifier.weight(1f))
            else DataPane(vm, onCell, Modifier.weight(1f))
        }
    }
}

@Composable private fun TableList(vm: AppViewModel, modifier: Modifier) {
    val s = vm.state
    Column(modifier) {
        OutlinedTextField(s.tableFilter, { s.tableFilter = it }, label = { Text(stringResource(R.string.filter_tables)) }, modifier = Modifier.fillMaxWidth(), singleLine = true)
        if (s.tableLoading) LinearProgressIndicator(Modifier.fillMaxWidth())
        LazyColumn(Modifier.weight(1f)) {
            items(s.tables.filter { it.name.contains(s.tableFilter, ignoreCase = true) }, key = { it.name }) { table ->
                Text(
                    table.name,
                    Modifier.fillMaxWidth().clickable { vm.loadTablePage(s.selectedDatabase, table.name) }.padding(horizontal = 8.dp, vertical = 14.dp),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

@Composable private fun SqlPane(vm: AppViewModel, onCell: (String) -> Unit, modifier: Modifier) {
    val s = vm.state
    // On a small screen with the keyboard open the pane scrolls and the grid keeps a usable height.
    BoxWithConstraints(modifier) {
        val gridHeight = maxOf(maxHeight * 0.6f, 200.dp)
        Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            OutlinedTextField(s.sql, { s.sql = it }, label = { Text(stringResource(R.string.sql)) }, modifier = Modifier.fillMaxWidth().heightIn(min = 88.dp, max = 180.dp),
                textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = vm::runQuery, enabled = !s.running) { Text(stringResource(R.string.run)) }
                OutlinedButton(onClick = vm::cancelQuery, enabled = s.running) { Text(stringResource(R.string.cancel)) }
                if (s.running) androidx.compose.material3.CircularProgressIndicator(Modifier.padding(6.dp).width(22.dp), strokeWidth = 2.dp)
            }
            if (s.history.isNotEmpty()) {
                Text(stringResource(R.string.recent_statements))
                Row(Modifier.horizontalScroll(rememberScrollState())) { s.history.forEach { sql -> TextButton(onClick = { s.sql = sql }) { Text(sql.take(36), maxLines = 1) } } }
            }
            if (s.results.size > 1) ScrollableTabRow(selectedTabIndex = s.selectedResult) {
                s.results.forEachIndexed { i, _ -> Tab(s.selectedResult == i, { s.selectedResult = i }, text = { Text(stringResource(R.string.result_n, i + 1)) }) }
            }
            val result = s.results.getOrNull(s.selectedResult)
            if (result != null) ResultGrid(result, onCell, Modifier.height(gridHeight), true)
        }
    }
}

@Composable private fun DataPane(vm: AppViewModel, onCell: (String) -> Unit, modifier: Modifier) {
    val s = vm.state
    Column(modifier) {
        s.tableRows?.let { table ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                TextButton(onClick = vm::closeTable) { Text(stringResource(R.string.back_to_tables)) }
                Text(
                    pluralStringResource(R.plurals.table_rows, table.rows.size, s.displayedTable, table.rows.size),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
            ResultGrid(table, onCell, Modifier.weight(1f), false) {
                if (table.truncated) {
                    TextButton(
                        onClick = { vm.loadTablePage(s.selectedDatabase, s.displayedTable, true) },
                        enabled = !s.tableLoading,
                    ) { Text(stringResource(R.string.load_more)) }
                }
            }
        } ?: Text(stringResource(R.string.select_table))
    }
}

@Composable private fun ResultGrid(
    table: ResultTable,
    onCell: (String) -> Unit,
    modifier: Modifier,
    isQuery: Boolean,
    footer: @Composable () -> Unit = {},
) {
    Column(modifier.fillMaxSize()) {
        if (isQuery && table.truncated) Text(stringResource(R.string.truncated), color = MaterialTheme.colorScheme.error)
        if (isQuery && table.columns.isEmpty()) Text(stringResource(R.string.rows_affected, table.rowsAffected.toString()))
        else if (isQuery) Text(pluralStringResource(R.plurals.result_rows, table.rows.size, table.rows.size))
        val scroll = rememberScrollState()
        Row(Modifier.horizontalScroll(scroll)) { table.columns.forEach { Text(it, Modifier.width(150.dp).padding(8.dp), style = MaterialTheme.typography.labelLarge) } }
        HorizontalDivider()
        LazyColumn(Modifier.weight(1f).horizontalScroll(scroll)) {
            items(table.rows) { row -> Row { row.forEach { value ->
                val shown = value ?: stringResource(R.string.null_value)
                Text(
                    shown,
                    Modifier.width(150.dp).clickable { onCell(shown) }.heightIn(min = 40.dp).padding(8.dp),
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    style = MaterialTheme.typography.bodyMedium,
                    fontStyle = if (value == null) FontStyle.Italic else null,
                    color = if (value == null) MaterialTheme.colorScheme.outline else MaterialTheme.colorScheme.onSurface,
                )
            } } }
            item { footer() }
        }
    }
}
