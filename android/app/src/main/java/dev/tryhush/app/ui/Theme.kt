package dev.tryhush.app.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

object HushColors {
    val Bg = Color(0xFF080807)
    val Card = Color(0xFF121412)
    val CardElevated = Color(0xFF171B18)
    val Border = Color(0xFF232824)
    val Emerald = Color(0xFF7FC59A)
    val EmeraldDim = Color(0xFF183022)
    val Text = Color(0xFFF0EFE8)
    val TextMuted = Color(0xFF949991)
    val Danger = Color(0xFFEF5350)
    val DangerDim = Color(0xFF2D1415)
    val Amber = Color(0xFFF5B959)
    val AmberDim = Color(0xFF2B2212)
}

private val HushDarkScheme = darkColorScheme(
    primary = HushColors.Emerald,
    onPrimary = Color(0xFF08140C),
    secondary = HushColors.Emerald,
    onSecondary = Color(0xFF08140C),
    background = HushColors.Bg,
    onBackground = HushColors.Text,
    surface = HushColors.Card,
    onSurface = HushColors.Text,
    surfaceVariant = HushColors.CardElevated,
    onSurfaceVariant = HushColors.TextMuted,
    outline = HushColors.Border,
    error = HushColors.Danger,
    onError = Color.White,
)

@Composable
fun HushTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = HushDarkScheme,
        content = content,
    )
}
