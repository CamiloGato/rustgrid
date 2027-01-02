package io.github.camilogato.rustgrid

import android.content.Context
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.compose.viewModel

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge(SystemBarStyle.auto(Color.TRANSPARENT, Color.TRANSPARENT))
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= 33) setRecentsScreenshotEnabled(false)
        setContent {
            val vm: AppViewModel = viewModel(factory = object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(modelClass: Class<T>): T {
                    val prefs = applicationContext.getSharedPreferences("rustgrid", Context.MODE_PRIVATE)
                    return AppViewModel(
                        NativeBackend(applicationContext), PreferencesStorage(prefs, SecureStore()),
                        applicationContext.filesDir.absolutePath,
                        getString(R.string.password_decrypt_error), getString(R.string.key_decrypt_error),
                        getString(R.string.cancelled), getString(R.string.invalid_port),
                        getString(R.string.invalid_ssh_port),
                        getString(R.string.connections_unreadable),
                        { applicationContext.getString(R.string.copy_of, it) },
                    ) as T
                }
            })
            MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
                RustGridScreens(vm)
            }
        }
    }
}
