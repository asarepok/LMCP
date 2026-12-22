import 'package:flutter/material.dart';

abstract final class AppColors {
  static const background = Color(0xFF0E1722);
  static const surface = Color(0xFF192633);
  static const surfaceRaised = Color(0xFF223342);
  static const surfaceInset = Color(0xFF14202B);
  static const border = Color(0xFF344858);
  static const accent = Color(0xFF53D6C5);
  static const accentInk = Color(0xFF09201F);
  static const textPrimary = Color(0xFFEAF2F5);
  static const textSecondary = Color(0xFFB0C0CC);
  static const textMuted = Color(0xFF879AA8);
  static const warning = Color(0xFFF4B860);
  static const error = Color(0xFFFF7770);
  static const info = Color(0xFF91B2C7);
}

abstract final class GroundStationTheme {
  static ThemeData get dark {
    final scheme =
        ColorScheme.fromSeed(
          seedColor: AppColors.accent,
          brightness: Brightness.dark,
          surface: AppColors.surface,
        ).copyWith(
          primary: AppColors.accent,
          onPrimary: AppColors.accentInk,
          secondary: const Color(0xFF91B7F8),
          onSurface: AppColors.textPrimary,
          outline: AppColors.border,
        );

    return ThemeData(
      brightness: Brightness.dark,
      colorScheme: scheme,
      scaffoldBackgroundColor: AppColors.background,
      useMaterial3: true,
      appBarTheme: const AppBarTheme(
        backgroundColor: AppColors.background,
        foregroundColor: AppColors.textPrimary,
        surfaceTintColor: Colors.transparent,
      ),
      cardTheme: const CardThemeData(
        color: AppColors.surface,
        elevation: 0,
        margin: EdgeInsets.zero,
      ),
      dividerColor: AppColors.border,
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: AppColors.surfaceInset,
        labelStyle: const TextStyle(color: AppColors.textSecondary),
        hintStyle: const TextStyle(color: AppColors.textMuted),
        prefixIconColor: AppColors.textSecondary,
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: AppColors.border),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: AppColors.border),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: AppColors.accent, width: 1.5),
        ),
      ),
      filledButtonTheme: FilledButtonThemeData(
        style: FilledButton.styleFrom(
          backgroundColor: AppColors.accent,
          foregroundColor: AppColors.accentInk,
          textStyle: const TextStyle(fontWeight: FontWeight.w700),
        ),
      ),
      outlinedButtonTheme: OutlinedButtonThemeData(
        style: OutlinedButton.styleFrom(
          foregroundColor: AppColors.accent,
          side: const BorderSide(color: AppColors.border),
        ),
      ),
    );
  }
}
