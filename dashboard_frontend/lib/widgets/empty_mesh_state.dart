import 'package:flutter/material.dart';

import '../app_theme.dart';

class EmptyMeshState extends StatelessWidget {
  const EmptyMeshState({super.key, required this.attached});

  final bool attached;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 42),
        child: Column(
          children: [
            Icon(
              attached ? Icons.wifi_tethering : Icons.device_hub,
              size: 34,
              color: AppColors.textMuted,
            ),
            const SizedBox(height: 12),
            Text(
              attached
                  ? 'Waiting for mesh-health reports'
                  : 'No mesh-health data yet',
              style: const TextStyle(fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: 5),
            Text(
              attached
                  ? 'Reports will appear when the local node or its peers respond.'
                  : 'Connect to an LMCP node to begin monitoring the mesh.',
              textAlign: TextAlign.center,
              style: const TextStyle(color: AppColors.textSecondary),
            ),
          ],
        ),
      ),
    );
  }
}
