package cc.xlei.fuckipv6.android

import android.content.res.Configuration
import android.view.ContextThemeWrapper
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import cc.xlei.fuckipv6.android.ui.FuckIpv6Theme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AndroidThemeTest {
    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun composeAndWindowFollowLightConfiguration() = verifyTheme(false, Color(0xFFF2EDE2))

    @Test
    fun composeAndWindowFollowDarkConfiguration() = verifyTheme(true, Color(0xFF11161D))

    private fun verifyTheme(dark: Boolean, expectedBackground: Color) {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val configuration = Configuration(context.resources.configuration).apply {
            val nightFlag = if (dark) Configuration.UI_MODE_NIGHT_YES else Configuration.UI_MODE_NIGHT_NO
            uiMode = (uiMode and Configuration.UI_MODE_NIGHT_MASK.inv()) or nightFlag
        }
        val themedContext = ContextThemeWrapper(
            context.createConfigurationContext(configuration),
            R.style.Theme_FuckIpv6,
        )
        val window = themedContext.obtainStyledAttributes(
            intArrayOf(
                android.R.attr.windowBackground,
                android.R.attr.windowLightStatusBar,
                android.R.attr.windowLightNavigationBar,
            ),
        )
        try {
            assertEquals(expectedBackground.toArgb(), window.getColor(0, 0))
            assertEquals(!dark, window.getBoolean(1, dark))
            assertEquals(!dark, window.getBoolean(2, dark))
        } finally {
            window.recycle()
        }

        lateinit var scheme: ColorScheme
        composeRule.setContent {
            CompositionLocalProvider(LocalConfiguration provides configuration) {
                FuckIpv6Theme {
                    val colors = MaterialTheme.colorScheme
                    SideEffect { scheme = colors }
                }
            }
        }
        composeRule.runOnIdle {
            assertEquals(expectedBackground, scheme.background)
            checkContrast("body", scheme.onBackground, scheme.background)
            checkContrast("card", scheme.onSurface, scheme.surfaceContainerHighest)
            checkContrast("secondary", scheme.onSurfaceVariant, scheme.surfaceContainerHighest)
            checkContrast("button", scheme.onPrimary, scheme.primary)
            checkContrast("error", scheme.error, scheme.surfaceContainerHighest)
            checkContrast("error container", scheme.onErrorContainer, scheme.errorContainer)
            if (dark) {
                checkContrast("warning", scheme.tertiary, scheme.surfaceContainerHighest)
                checkContrast("selection", scheme.onSecondaryContainer, scheme.secondaryContainer)
            }
        }
    }

    private fun checkContrast(role: String, foreground: Color, background: Color) {
        val text = foreground.luminance().toDouble()
        val surface = background.luminance().toDouble()
        val ratio = (maxOf(text, surface) + 0.05) / (minOf(text, surface) + 0.05)
        assertTrue("$role contrast $ratio is below 4.5:1", ratio >= 4.5)
    }
}
