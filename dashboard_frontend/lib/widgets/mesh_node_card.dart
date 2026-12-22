import 'package:flutter/material.dart';

import '../app_theme.dart';
import '../models/network_models.dart';
import 'connection_status_badge.dart';

class MeshNodeCard extends StatelessWidget {
  const MeshNodeCard({super.key, required this.node, required this.isLocal});

  final MeshNode node;
  final bool isLocal;

  @override
  Widget build(BuildContext context) {
    final report = node.report;
    final fresh = node.reportAgeSeconds != null && node.reportAgeSeconds! < 30;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            _NodeTitle(
              node: node,
              isLocal: isLocal,
              hasReport: report != null,
              isFresh: fresh,
            ),
            const SizedBox(height: 17),
            if (report == null)
              const Text(
                'Waiting for a mesh-health report from this node.',
                style: TextStyle(color: AppColors.textSecondary),
              )
            else ...[
              Wrap(
                spacing: 9,
                runSpacing: 9,
                children: [
                  _MiniMetric(
                    label: 'UPTIME',
                    value: _formatUptime(report.uptimeSeconds),
                  ),
                  _MiniMetric(label: 'SENT', value: _counter(report, 'sent')),
                  _MiniMetric(
                    label: 'RECEIVED',
                    value: _counter(report, 'received'),
                  ),
                  _MiniMetric(
                    label: 'FORWARDED',
                    value: _counter(report, 'forwarded'),
                  ),
                  _MiniMetric(
                    label: 'DROPS',
                    value:
                        '${_counter(report, 'security_drops')}/${_counter(report, 'other_drops')}',
                  ),
                  _MiniMetric(
                    label: 'ROUTES',
                    value: '${report.routes.length}',
                  ),
                  _MiniMetric(
                    label: 'NEIGHBOURS',
                    value: '${report.neighbours.length}',
                  ),
                ],
              ),
              const SizedBox(height: 14),
              _ReportMeta(node: node),
              if (report.routes.isNotEmpty) ...[
                const SizedBox(height: 16),
                const _Subheading('Routes'),
                const SizedBox(height: 6),
                for (final route in report.routes)
                  _DetailRow(
                    leading: 'To ${route['destination_id'] ?? '—'}',
                    trailing:
                        'via ${route['next_hop_id'] ?? '—'}  ·  ${route['hop_count'] ?? '—'} hops',
                  ),
              ],
              if (report.neighbours.isNotEmpty) ...[
                const SizedBox(height: 16),
                const _Subheading('Neighbours'),
                const SizedBox(height: 6),
                for (final neighbour in report.neighbours)
                  _NeighbourRow(neighbour: neighbour),
              ],
            ],
          ],
        ),
      ),
    );
  }
}

class _NodeTitle extends StatelessWidget {
  const _NodeTitle({
    required this.node,
    required this.isLocal,
    required this.hasReport,
    required this.isFresh,
  });

  final MeshNode node;
  final bool isLocal;
  final bool hasReport;
  final bool isFresh;

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        Container(
          width: 38,
          height: 38,
          decoration: BoxDecoration(
            color: AppColors.accent.withValues(alpha: .12),
            borderRadius: BorderRadius.circular(10),
          ),
          child: const Icon(Icons.device_hub, color: AppColors.accent),
        ),
        const SizedBox(width: 11),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                node.name,
                style: const TextStyle(
                  fontWeight: FontWeight.w700,
                  fontSize: 16,
                ),
              ),
              Text(
                'Node ${node.nodeId}${isLocal ? ' · Ground station' : ''}',
                style: const TextStyle(
                  color: AppColors.textMuted,
                  fontSize: 12,
                ),
              ),
            ],
          ),
        ),
        ConnectionStatusBadge(
          label: !hasReport
              ? 'NO REPORT'
              : isFresh
              ? 'LIVE'
              : 'STALE',
          active: hasReport && isFresh,
        ),
      ],
    );
  }
}

class _ReportMeta extends StatelessWidget {
  const _ReportMeta({required this.node});

  final MeshNode node;

  @override
  Widget build(BuildContext context) {
    final age = node.reportAgeSeconds;
    final ageText = age == null
        ? 'No report yet'
        : '${age.toStringAsFixed(1)} s ago';
    return Row(
      children: [
        Expanded(
          child: Text(
            'Report $ageText',
            style: const TextStyle(color: AppColors.textMuted, fontSize: 12),
          ),
        ),
        Text(
          '${node.updatesReceived} updates · ${node.updatesLost} lost',
          style: const TextStyle(color: AppColors.textMuted, fontSize: 12),
        ),
      ],
    );
  }
}

class _NeighbourRow extends StatelessWidget {
  const _NeighbourRow({required this.neighbour});

  final Map<String, dynamic> neighbour;

  @override
  Widget build(BuildContext context) {
    final packets = (neighbour['packets_heard'] as num?)?.toInt() ?? 0;
    final rssi = (neighbour['rssi_total'] as num?)?.toInt() ?? 0;
    final snr = (neighbour['snr_total_quarter_db'] as num?)?.toInt() ?? 0;
    final age = (neighbour['seconds_since_last_heard'] as num?)?.toInt();
    final averageRssi = packets == 0
        ? '—'
        : '${(rssi / packets).toStringAsFixed(1)} dBm';
    final averageSnr = packets == 0
        ? '—'
        : '${(snr / packets / 4).toStringAsFixed(1)} dB';
    return _DetailRow(
      leading: 'Node ${neighbour['node_id'] ?? '—'}',
      trailing:
          '$averageRssi RSSI · $averageSnr SNR · ${age == null ? '—' : '${age}s'} ago',
    );
  }
}

class _MiniMetric extends StatelessWidget {
  const _MiniMetric({required this.label, required this.value});

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    return Container(
      constraints: const BoxConstraints(minWidth: 94),
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
      decoration: BoxDecoration(
        color: AppColors.surfaceInset,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: AppColors.border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            label,
            style: const TextStyle(
              fontSize: 9,
              color: AppColors.textMuted,
              letterSpacing: .7,
            ),
          ),
          const SizedBox(height: 3),
          Text(
            value,
            style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w600),
          ),
        ],
      ),
    );
  }
}

class _DetailRow extends StatelessWidget {
  const _DetailRow({required this.leading, required this.trailing});

  final String leading;
  final String trailing;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 5),
      child: Row(
        children: [
          Expanded(child: Text(leading, style: const TextStyle(fontSize: 12))),
          Text(
            trailing,
            style: const TextStyle(
              fontSize: 11,
              color: AppColors.textSecondary,
            ),
          ),
        ],
      ),
    );
  }
}

class _Subheading extends StatelessWidget {
  const _Subheading(this.label);

  final String label;

  @override
  Widget build(BuildContext context) {
    return Text(
      label,
      style: const TextStyle(
        fontSize: 12,
        fontWeight: FontWeight.w700,
        color: AppColors.accent,
      ),
    );
  }
}

String _counter(MeshReport report, String key) =>
    '${report.counters[key] ?? 0}';

String _formatUptime(int seconds) {
  final duration = Duration(seconds: seconds);
  final days = duration.inDays;
  final hours = duration.inHours % 24;
  final minutes = duration.inMinutes % 60;
  final remainingSeconds = duration.inSeconds % 60;
  if (days > 0) return '${days}d ${hours}h';
  return '${hours.toString().padLeft(2, '0')}:${minutes.toString().padLeft(2, '0')}:${remainingSeconds.toString().padLeft(2, '0')}';
}
