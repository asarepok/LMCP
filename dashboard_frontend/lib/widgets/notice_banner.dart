import 'package:flutter/material.dart';

import '../app_theme.dart';

class NoticeBanner extends StatelessWidget {
  const NoticeBanner._({
    required this.message,
    required this.icon,
    required this.color,
  });

  factory NoticeBanner.error({required String message}) => NoticeBanner._(
    message: message,
    icon: Icons.error_outline,
    color: AppColors.error,
  );

  factory NoticeBanner.warning({required String message}) => NoticeBanner._(
    message: message,
    icon: Icons.warning_amber,
    color: AppColors.warning,
  );

  final String message;
  final IconData icon;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: color.withValues(alpha: .08),
        border: Border.all(color: color.withValues(alpha: .25)),
        borderRadius: BorderRadius.circular(9),
      ),
      child: Row(
        children: [
          Icon(icon, size: 18, color: color),
          const SizedBox(width: 9),
          Expanded(
            child: Text(message, style: TextStyle(color: color)),
          ),
        ],
      ),
    );
  }
}
