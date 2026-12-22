class SerialPortInfo {
  const SerialPortInfo({
    required this.port,
    required this.description,
    required this.hardwareId,
  });

  final String port;
  final String description;
  final String hardwareId;

  factory SerialPortInfo.fromJson(Map<String, dynamic> json) {
    return SerialPortInfo(
      port: json['port'] as String? ?? '',
      description: json['description'] as String? ?? 'Serial port',
      hardwareId: json['hardware_id'] as String? ?? '',
    );
  }
}

class ConnectionStatus {
  const ConnectionStatus({
    required this.connected,
    required this.port,
    required this.attached,
    required this.nodeId,
    required this.networkId,
    required this.error,
  });

  final bool connected;
  final String? port;
  final bool attached;
  final int? nodeId;
  final String? networkId;
  final String? error;

  factory ConnectionStatus.fromJson(Map<String, dynamic> json) {
    return ConnectionStatus(
      connected: json['connected'] as bool? ?? false,
      port: json['port'] as String?,
      attached: json['attached'] as bool? ?? false,
      nodeId: json['node_id'] as int?,
      networkId: json['network_id'] as String?,
      error: json['error'] as String?,
    );
  }

  factory ConnectionStatus.disconnected() => const ConnectionStatus(
    connected: false,
    port: null,
    attached: false,
    nodeId: null,
    networkId: null,
    error: null,
  );
}
