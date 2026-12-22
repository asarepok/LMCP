import 'package:flutter/material.dart';

import '../app_theme.dart';

class TelemetryNotice extends StatelessWidget {
  const TelemetryNotice({super.key});

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(15),
      decoration: BoxDecoration(
        color: AppColors.surfaceRaised,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: AppColors.border),
      ),
      child: const Row(
        children: [
          Icon(Icons.info_outline, size: 19, color: AppColors.info),
          SizedBox(width: 12),
          Expanded(
            child: Text(
              'GPS, battery, and altitude are not exposed by the current backend API. This dashboard shows only data the API reports.',
              style: TextStyle(color: AppColors.textSecondary, height: 1.4),
            ),
          ),
        ],
      ),
    );
  }
}
