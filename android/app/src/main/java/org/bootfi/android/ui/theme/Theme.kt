package org.bootfi.android.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable

private val LightColors = lightColorScheme(
    primary = BootfiPrimaryLight,
    onPrimary = BootfiOnPrimaryLight,
    primaryContainer = BootfiPrimaryContainerLight,
    onPrimaryContainer = BootfiOnPrimaryContainerLight,
    background = BootfiBackgroundLight,
    surface = BootfiSurfaceLight,
    surfaceVariant = BootfiSurfaceVariantLight,
)

private val DarkColors = darkColorScheme(
    primary = BootfiPrimaryDark,
    onPrimary = BootfiOnPrimaryDark,
    primaryContainer = BootfiPrimaryContainerDark,
    onPrimaryContainer = BootfiOnPrimaryContainerDark,
    background = BootfiBackgroundDark,
    surface = BootfiSurfaceDark,
    surfaceVariant = BootfiSurfaceVariantDark,
)

@Composable
fun BootfiTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        typography = BootfiTypography,
        content = content,
    )
}
