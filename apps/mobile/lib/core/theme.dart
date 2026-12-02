import 'package:flutter/material.dart';

const kBackground = Color(0xFF080F1C);
const kSurface = Color(0xFF0B1526);
const kRaised = Color(0xFF111E33);
const kBorder = Color(0xFF1E293B);
const kPrimary = Color(0xFF38BDF8);
const kMuted = Color(0xFF94A3B8);
const kCritical = Color(0xFFF87171);
const kHigh = Color(0xFFFB923C);
const kMedium = Color(0xFFFBBF24);
const kLow = Color(0xFF38BDF8);
const kSuccess = Color(0xFF34D399);

ThemeData buildTheme() {
  final base = ThemeData(
    useMaterial3: true,
    brightness: Brightness.dark,
    colorScheme: const ColorScheme.dark(
      primary: kPrimary,
      onPrimary: Color(0xFF04121F),
      secondary: kSuccess,
      onSecondary: Color(0xFF04121F),
      surface: kSurface,
      onSurface: Color(0xFFE2E8F0),
      error: kCritical,
      onError: Colors.white,
      outline: kBorder,
    ),
    scaffoldBackgroundColor: kBackground,
  );
  return base.copyWith(
    appBarTheme: const AppBarTheme(
      backgroundColor: kBackground,
      surfaceTintColor: Colors.transparent,
      elevation: 0,
      centerTitle: false,
      titleTextStyle: TextStyle(color: Color(0xFFE2E8F0), fontSize: 18, fontWeight: FontWeight.w600),
      iconTheme: IconThemeData(color: Color(0xFFE2E8F0)),
    ),
    cardTheme: CardThemeData(
      color: kSurface,
      elevation: 0,
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14), side: const BorderSide(color: kBorder, width: 0.6)),
    ),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: const Color(0xFF060D18),
      contentPadding: const EdgeInsets.symmetric(horizontal: 14, vertical: 14),
      hintStyle: const TextStyle(color: kMuted, fontSize: 13),
      border: OutlineInputBorder(borderRadius: BorderRadius.circular(10), borderSide: const BorderSide(color: kBorder)),
      enabledBorder: OutlineInputBorder(borderRadius: BorderRadius.circular(10), borderSide: const BorderSide(color: kBorder)),
      focusedBorder: OutlineInputBorder(borderRadius: BorderRadius.circular(10), borderSide: const BorderSide(color: kPrimary)),
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        minimumSize: const Size.fromHeight(48),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
        textStyle: const TextStyle(fontWeight: FontWeight.w600, fontSize: 14),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        minimumSize: const Size.fromHeight(46),
        side: const BorderSide(color: kBorder),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
      ),
    ),
    navigationBarTheme: NavigationBarThemeData(
      backgroundColor: const Color(0xFF070E1B),
      indicatorColor: kPrimary.withValues(alpha: 0.14),
      surfaceTintColor: Colors.transparent,
      labelTextStyle: WidgetStateProperty.all(const TextStyle(fontSize: 10, color: kMuted)),
      iconTheme: WidgetStateProperty.resolveWith((states) => IconThemeData(
            size: 22,
            color: states.contains(WidgetState.selected) ? kPrimary : kMuted,
          )),
    ),
    dividerTheme: const DividerThemeData(color: kBorder, thickness: 0.6, space: 1),
    snackBarTheme: const SnackBarThemeData(backgroundColor: kRaised, contentTextStyle: TextStyle(color: Color(0xFFE2E8F0))),
    tabBarTheme: const TabBarThemeData(labelColor: kPrimary, unselectedLabelColor: kMuted, indicatorColor: kPrimary, dividerColor: kBorder),
  );
}

Color severityColor(String severity) {
  switch (severity.toLowerCase()) {
    case 'critical':
      return kCritical;
    case 'high':
      return kHigh;
    case 'medium':
      return kMedium;
    case 'low':
      return kLow;
    case 'resolved':
    case 'fixed':
      return kSuccess;
    default:
      return kMuted;
  }
}
