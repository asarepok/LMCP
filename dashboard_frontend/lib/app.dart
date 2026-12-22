import 'package:flutter/material.dart';

import 'app_theme.dart';
import 'screens/dashboard_screen.dart';

class GroundStationApp extends StatelessWidget {
  const GroundStationApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'LMCP Ground Station',
      debugShowCheckedModeBanner: false,
      theme: GroundStationTheme.dark,
      home: const DashboardScreen(),
    );
  }
}
