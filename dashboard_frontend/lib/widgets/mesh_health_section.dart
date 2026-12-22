import 'package:flutter/material.dart';

import '../app_theme.dart';
import '../models/network_models.dart';
import 'empty_mesh_state.dart';
import 'mesh_node_card.dart';
import 'notice_banner.dart';
import 'section_header.dart';

class MeshHealthSection extends StatelessWidget {
  const MeshHealthSection({
    super.key,
    required this.network,
    required this.attached,
    required this.error,
  });

  final NetworkState network;
  final bool attached;
  final String? error;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        SectionHeader(
          title: 'Mesh health',
          subtitle: 'Live reports received from this node and its LMCP peers',
          trailing: network.networkId == null
              ? null
              : _NetworkLabel(networkId: network.networkId!),
        ),
        const SizedBox(height: 14),
        if (error != null) ...[
          NoticeBanner.error(message: error!),
          const SizedBox(height: 12),
        ],
        if (network.adminRequired) ...[
          NoticeBanner.warning(
            message:
                'The node refused peer subscriptions because administrator access is required.',
          ),
          const SizedBox(height: 12),
        ],
        if (network.nodes.isEmpty)
          EmptyMeshState(attached: attached)
        else
          LayoutBuilder(
            builder: (context, constraints) {
              final columns = constraints.maxWidth > 620 ? 2 : 1;
              final cardWidth =
                  (constraints.maxWidth - (columns - 1) * 16) / columns;
              return Wrap(
                spacing: 16,
                runSpacing: 16,
                children: [
                  for (final node in network.nodes)
                    SizedBox(
                      width: cardWidth,
                      child: MeshNodeCard(
                        node: node,
                        isLocal: node.nodeId == network.ownNodeId,
                      ),
                    ),
                ],
              );
            },
          ),
      ],
    );
  }
}

class _NetworkLabel extends StatelessWidget {
  const _NetworkLabel({required this.networkId});

  final String networkId;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
      decoration: BoxDecoration(
        color: AppColors.surfaceRaised,
        borderRadius: BorderRadius.circular(20),
      ),
      child: Text(
        'Network $networkId',
        style: const TextStyle(fontSize: 11, color: AppColors.textSecondary),
      ),
    );
  }
}
