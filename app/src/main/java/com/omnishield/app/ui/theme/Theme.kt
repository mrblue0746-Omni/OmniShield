package com.omnishield.app.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import com.omnishield.app.core.ThemePreset

data class OmniColors(
    val accentCyan: Color,
    val accentViolet: Color,
    val accentEmerald: Color,
    val accentAmber: Color,
    val accentRose: Color,
    val statusActiveBg: Color,
    val statusInactiveBg: Color,
    val isDark: Boolean
)

val LocalOmniColors = staticCompositionLocalOf { ObsidianOmniColors }

private val ObsidianScheme = darkColorScheme(
    primary = Color(0xFF38BDF8),
    onPrimary = Color(0xFF061E2E),
    primaryContainer = Color(0xFF0F3A56),
    onPrimaryContainer = Color(0xFFBAE6FD),
    secondary = Color(0xFFA78BFA),
    onSecondary = Color(0xFF211245),
    secondaryContainer = Color(0xFF2D2252),
    onSecondaryContainer = Color(0xFFDDD6FE),
    tertiary = Color(0xFF34D399),
    onTertiary = Color(0xFF052E1E),
    background = Color(0xFF0B0F17),
    onBackground = Color(0xFFF1F5F9),
    surface = Color(0xFF0F1522),
    onSurface = Color(0xFFF1F5F9),
    surfaceVariant = Color(0xFF1A2234),
    onSurfaceVariant = Color(0xFF94A3B8),
    surfaceContainerLowest = Color(0xFF070A10),
    surfaceContainerLow = Color(0xFF111827),
    surfaceContainer = Color(0xFF161F30),
    surfaceContainerHigh = Color(0xFF1E293B),
    surfaceContainerHighest = Color(0xFF273449),
    outline = Color(0xFF334155),
    outlineVariant = Color(0xFF1E293B),
    error = Color(0xFFFB7185),
    onError = Color(0xFF4C0519)
)

private val ObsidianOmniColors = OmniColors(
    accentCyan = Color(0xFF38BDF8),
    accentViolet = Color(0xFFA78BFA),
    accentEmerald = Color(0xFF34D399),
    accentAmber = Color(0xFFFBBF24),
    accentRose = Color(0xFFFB7185),
    statusActiveBg = Color(0xFF07291F),
    statusInactiveBg = Color(0xFF141C2B),
    isDark = true
)

private val AmoledScheme = ObsidianScheme.copy(
    primary = Color(0xFF34D399),
    onPrimary = Color(0xFF022C22),
    primaryContainer = Color(0xFF064E3B),
    onPrimaryContainer = Color(0xFFA7F3D0),
    background = Color(0xFF000000),
    surface = Color(0xFF050505),
    surfaceContainerLowest = Color(0xFF000000),
    surfaceContainerLow = Color(0xFF0A0A0C),
    surfaceContainer = Color(0xFF111216),
    surfaceContainerHigh = Color(0xFF181A20),
    surfaceContainerHighest = Color(0xFF22252E),
    outline = Color(0xFF272A34),
    outlineVariant = Color(0xFF1A1C22)
)

private val AmoledOmniColors = ObsidianOmniColors.copy(
    accentCyan = Color(0xFF38BDF8),
    accentEmerald = Color(0xFF34D399),
    statusActiveBg = Color(0xFF05241A),
    statusInactiveBg = Color(0xFF0D0F14)
)

private val MidnightScheme = darkColorScheme(
    primary = Color(0xFFFB7185),
    onPrimary = Color(0xFF3B0714),
    primaryContainer = Color(0xFF54182B),
    onPrimaryContainer = Color(0xFFFFD1D9),
    secondary = Color(0xFF818CF8),
    onSecondary = Color(0xFF14184A),
    secondaryContainer = Color(0xFF262A5C),
    onSecondaryContainer = Color(0xFFE0E7FF),
    tertiary = Color(0xFF2DD4BF),
    onTertiary = Color(0xFF042F2E),
    background = Color(0xFF0D0E21),
    onBackground = Color(0xFFF3F4FF),
    surface = Color(0xFF13152E),
    onSurface = Color(0xFFF3F4FF),
    surfaceVariant = Color(0xFF1E2144),
    onSurfaceVariant = Color(0xFFA5AACB),
    surfaceContainerLowest = Color(0xFF090A18),
    surfaceContainerLow = Color(0xFF151735),
    surfaceContainer = Color(0xFF1C1F42),
    surfaceContainerHigh = Color(0xFF252853),
    surfaceContainerHighest = Color(0xFF303468),
    outline = Color(0xFF3D427E),
    outlineVariant = Color(0xFF252853),
    error = Color(0xFFF87171),
    onError = Color(0xFF450A0A)
)

private val MidnightOmniColors = OmniColors(
    accentCyan = Color(0xFF2DD4BF),
    accentViolet = Color(0xFF818CF8),
    accentEmerald = Color(0xFF34D399),
    accentAmber = Color(0xFFFCD34D),
    accentRose = Color(0xFFFB7185),
    statusActiveBg = Color(0xFF0F2D2E),
    statusInactiveBg = Color(0xFF181B3A),
    isDark = true
)

private val PaperLightScheme = lightColorScheme(
    primary = Color(0xFF1D4ED8),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFDBEAFE),
    onPrimaryContainer = Color(0xFF1E3A8A),
    secondary = Color(0xFF7C3AED),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFEDE9FE),
    onSecondaryContainer = Color(0xFF4C1D95),
    tertiary = Color(0xFF059669),
    onTertiary = Color.White,
    background = Color(0xFFF5F4F0),
    onBackground = Color(0xFF111827),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF111827),
    surfaceVariant = Color(0xFFEAE8E1),
    onSurfaceVariant = Color(0xFF57534E),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFFAF9F6),
    surfaceContainer = Color(0xFFF0EEE8),
    surfaceContainerHigh = Color(0xFFE7E4DC),
    surfaceContainerHighest = Color(0xFFDCD8CE),
    outline = Color(0xFFC7C2B6),
    outlineVariant = Color(0xFFE2DDD3),
    error = Color(0xFFDC2626),
    onError = Color.White
)

private val PaperOmniColors = OmniColors(
    accentCyan = Color(0xFF0284C7),
    accentViolet = Color(0xFF7C3AED),
    accentEmerald = Color(0xFF059669),
    accentAmber = Color(0xFFD97706),
    accentRose = Color(0xFFDC2626),
    statusActiveBg = Color(0xFFECFDF5),
    statusInactiveBg = Color(0xFFF0EEE8),
    isDark = false
)

val OmniTypography = Typography(
    displayLarge = TextStyle(fontSize = 42.sp, fontWeight = FontWeight.Light, letterSpacing = (-1.2).sp),
    displayMedium = TextStyle(fontSize = 32.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.5).sp),
    headlineMedium = TextStyle(fontSize = 24.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.3).sp),
    titleMedium = TextStyle(fontSize = 16.sp, fontWeight = FontWeight.SemiBold),
    bodyMedium = TextStyle(fontSize = 14.sp, lineHeight = 20.sp),
    labelLarge = TextStyle(fontSize = 14.sp, fontWeight = FontWeight.Medium),
    labelMedium = TextStyle(fontSize = 12.sp, fontWeight = FontWeight.Medium, fontFamily = FontFamily.SansSerif),
    labelSmall = TextStyle(fontSize = 10.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.6.sp)
)

@Composable
fun OmniShieldTheme(
    preset: ThemePreset = ThemePreset.OBSIDIAN,
    content: @Composable () -> Unit
) {
    val context = LocalContext.current
    val systemDark = isSystemInDarkTheme()
    val (colorScheme: ColorScheme, omniColors: OmniColors) = when (preset) {
        ThemePreset.OBSIDIAN -> ObsidianScheme to ObsidianOmniColors
        ThemePreset.AMOLED -> AmoledScheme to AmoledOmniColors
        ThemePreset.MIDNIGHT -> MidnightScheme to MidnightOmniColors
        ThemePreset.PAPER -> PaperLightScheme to PaperOmniColors
        ThemePreset.DYNAMIC -> {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val dyn = if (systemDark) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
                val omni = OmniColors(
                    accentCyan = dyn.primary,
                    accentViolet = dyn.secondary,
                    accentEmerald = dyn.tertiary,
                    accentAmber = if (systemDark) Color(0xFFFBBF24) else Color(0xFFD97706),
                    accentRose = dyn.error,
                    statusActiveBg = dyn.tertiaryContainer,
                    statusInactiveBg = dyn.surfaceContainer,
                    isDark = systemDark
                )
                dyn to omni
            } else {
                ObsidianScheme to ObsidianOmniColors
            }
        }
    }

    CompositionLocalProvider(LocalOmniColors provides omniColors) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = OmniTypography,
            content = content
        )
    }
}
