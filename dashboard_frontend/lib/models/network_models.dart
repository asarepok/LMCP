class NetworkState {
  const NetworkState({
    required this.attached,
    required this.ownNodeId,
    required this.networkId,
    required this.intervalSeconds,
    required this.adminRequired,
    required this.lastError,
    required this.nodes,
  });

  final bool attached;
  final int? ownNodeId;
  final String? networkId;
  final num intervalSeconds;
  final bool adminRequired;
  final String? lastError;
  final List<MeshNode> nodes;

  factory NetworkState.fromJson(Map<String, dynamic> json) {
    final rawNodes = json['nodes'] as List<dynamic>? ?? const [];
    return NetworkState(
      attached: json['attached'] as bool? ?? false,
      ownNodeId: json['own_node_id'] as int?,
      networkId: json['network_id'] as String?,
      intervalSeconds: json['interval_seconds'] as num? ?? 0,
      adminRequired: json['admin_required'] as bool? ?? false,
      lastError: json['last_error'] as String?,
      nodes: rawNodes
          .whereType<Map<String, dynamic>>()
          .map(MeshNode.fromJson)
          .toList(),
    );
  }

  factory NetworkState.empty() => const NetworkState(
    attached: false,
    ownNodeId: null,
    networkId: null,
    intervalSeconds: 0,
    adminRequired: false,
    lastError: null,
    nodes: [],
  );
}

class MeshNode {
  const MeshNode({
    required this.nodeId,
    required this.name,
    required this.reportAgeSeconds,
    required this.updatesReceived,
    required this.updatesLost,
    required this.subscription,
    required this.report,
  });

  final int nodeId;
  final String name;
  final num? reportAgeSeconds;
  final int updatesReceived;
  final int updatesLost;
  final String subscription;
  final MeshReport? report;

  factory MeshNode.fromJson(Map<String, dynamic> json) {
    final rawReport = json['report'];
    return MeshNode(
      nodeId: json['node_id'] as int? ?? -1,
      name: json['name'] as String? ?? 'Unknown node',
      reportAgeSeconds: json['report_age_seconds'] as num?,
      updatesReceived: json['updates_received'] as int? ?? 0,
      updatesLost: json['updates_lost'] as int? ?? 0,
      subscription: json['subscription'] as String? ?? 'unknown',
      report: rawReport is Map<String, dynamic>
          ? MeshReport.fromJson(rawReport)
          : null,
    );
  }
}

class MeshReport {
  const MeshReport({
    required this.uptimeSeconds,
    required this.counters,
    required this.routes,
    required this.neighbours,
  });

  final int uptimeSeconds;
  final Map<String, int> counters;
  final List<Map<String, dynamic>> routes;
  final List<Map<String, dynamic>> neighbours;

  factory MeshReport.fromJson(Map<String, dynamic> json) {
    final rawCounters = json['counters'] as Map<String, dynamic>? ?? const {};
    final rawRoutes = json['routes'] as List<dynamic>? ?? const [];
    final rawNeighbours = json['neighbours'] as List<dynamic>? ?? const [];
    return MeshReport(
      uptimeSeconds: json['uptime_seconds'] as int? ?? 0,
      counters: rawCounters.map(
        (key, value) => MapEntry(key, value as int? ?? 0),
      ),
      routes: rawRoutes.whereType<Map<String, dynamic>>().toList(),
      neighbours: rawNeighbours.whereType<Map<String, dynamic>>().toList(),
    );
  }
}
