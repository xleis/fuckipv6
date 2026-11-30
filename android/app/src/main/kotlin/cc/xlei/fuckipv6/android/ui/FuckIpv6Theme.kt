package cc.xlei.fuckipv6.android.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color

// Preserve the desktop paper palette in light mode.
private val PaperScheme = lightColorScheme(
    primary = Color(0xFF1F1C17),
    onPrimary = Color(0xFFF7F3EA),
    primaryContainer = Color(0xFFE9E2D3),
    onPrimaryContainer = Color(0xFF1F1C17),
    secondary = Color(0xFF4A443A),
    onSecondary = Color(0xFFF7F3EA),
    secondaryContainer = Color(0xFFE9E2D3),
    onSecondaryContainer = Color(0xFF1F1C17),
    tertiary = Color(0xFF8A6A1F),
    onTertiary = Color(0xFFF7F3EA),
    background = Color(0xFFF2EDE2),
    onBackground = Color(0xFF1F1C17),
    surface = Color(0xFFF7F3EA),
    onSurface = Color(0xFF1F1C17),
    surfaceDim = Color(0xFFE9E2D3),
    surfaceBright = Color(0xFFFBF8F2),
    surfaceContainerLowest = Color(0xFFF7F3EA),
    surfaceContainerLow = Color(0xFFF7F3EA),
    surfaceContainer = Color(0xFFF6F1E6),
    surfaceContainerHigh = Color(0xFFF7F3EA),
    // Material cards land on the highest container: on a paper surface the
    // panel must read as raised paper, not as a recessed well.
    surfaceContainerHighest = Color(0xFFFBF8F2),
    inverseSurface = Color(0xFF1F1C17),
    inverseOnSurface = Color(0xFFF7F3EA),
    inversePrimary = Color(0xFFF2EDE2),
    surfaceVariant = Color(0xFFE9E2D3),
    onSurfaceVariant = Color(0xFF6F6555),
    surfaceTint = Color(0xFF1F1C17),
    outline = Color(0x291F1C17),
    outlineVariant = Color(0x141F1C17),
    error = Color(0xFF8E2F22),
    onError = Color(0xFFF7F3EA),
    errorContainer = Color(0xFFF2E0DC),
    onErrorContainer = Color(0xFF6E241A),
    scrim = Color(0x661F1C17),
)

// Android adapter for the dark roles in PRODUCT_UI_REDESIGN.zh-CN.md §39.2.
private val NightScheme = darkColorScheme(
    primary = Color(0xFF5D91FF),
    onPrimary = Color(0xFF081425),
    primaryContainer = Color(0xFF243D63),
    onPrimaryContainer = Color(0xFFDBE7FF),
    secondary = Color(0xFFA6B2C0),
    onSecondary = Color(0xFF1B232C),
    secondaryContainer = Color(0xFF314050),
    onSecondaryContainer = Color(0xFFE2E8EF),
    tertiary = Color(0xFFE0A134),
    onTertiary = Color(0xFF1F1605),
    tertiaryContainer = Color(0xFF4B3510),
    onTertiaryContainer = Color(0xFFF5DEB3),
    background = Color(0xFF11161D),
    onBackground = Color(0xFFF3F6FA),
    surface = Color(0xFF171E27),
    onSurface = Color(0xFFF3F6FA),
    surfaceDim = Color(0xFF0D1218),
    surfaceBright = Color(0xFF303B47),
    surfaceContainerLowest = Color(0xFF10151B),
    surfaceContainerLow = Color(0xFF141A22),
    surfaceContainer = Color(0xFF171E27),
    surfaceContainerHigh = Color(0xFF1C242E),
    surfaceContainerHighest = Color(0xFF202A35),
    inverseSurface = Color(0xFFE2E8EF),
    inverseOnSurface = Color(0xFF202A35),
    inversePrimary = Color(0xFF214DA0),
    surfaceVariant = Color(0xFF202A35),
    onSurfaceVariant = Color(0xFFA6B2C0),
    surfaceTint = Color(0xFF5D91FF),
    outline = Color(0xFF8794A3),
    outlineVariant = Color(0xFF425160),
    error = Color(0xFFF06262),
    onError = Color(0xFF2E0E0E),
    errorContainer = Color(0xFF5E2529),
    onErrorContainer = Color(0xFFFFDAD6),
    scrim = Color.Black,
)

@Composable
fun FuckIpv6Theme(content: @Composable () -> Unit) {
    val scheme = if (isSystemInDarkTheme()) NightScheme else PaperScheme
    MaterialTheme(colorScheme = scheme) {
        Surface(modifier = Modifier.fillMaxSize(), color = scheme.background, content = content)
    }
}
