import 'package:flutter/material.dart';

import '../app_theme.dart';
import '../models/serial_models.dart';
import 'section_header.dart';

class ConnectionPanel extends StatelessWidget {
  const ConnectionPanel({
    super.key,
    required this.ports,
    required this.selectedPort,
    required this.connection,
    required this.busy,
    required this.onPortChanged,
    required this.onRefreshPorts,
    required this.onConnect,
    required this.onDisconnect,
  });

  final List<SerialPortInfo> ports;
  final String? selectedPort;
  final ConnectionStatus connection;
  final bool busy;
  final ValueChanged<String?> onPortChanged;
  final VoidCallback onRefreshPorts;
  final VoidCallback onConnect;
  final VoidCallback onDisconnect;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: LayoutBuilder(
          builder: (context, constraints) {
            final compact = constraints.maxWidth < 760;
            return Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const SectionHeader(
                  title: 'Flight controller link',
                  subtitle: 'USB serial connection to the LMCP board',
                ),
                const SizedBox(height: 16),
                Wrap(
                  spacing: 10,
                  runSpacing: 10,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    SizedBox(
                      width: compact ? constraints.maxWidth : 330,
                      child: DropdownButtonFormField<String>(
                        isExpanded: true,
                        initialValue:
                            ports.any((port) => port.port == selectedPort)
                            ? selectedPort
                            : null,
                        decoration: const InputDecoration(
                          labelText: 'USB serial port',
                          prefixIcon: Icon(Icons.usb),
                          border: OutlineInputBorder(),
                          isDense: true,
                        ),
                        hint: Text(
                          ports.isEmpty
                              ? 'No serial ports found'
                              : 'Select a port',
                        ),
                        items: ports
                            .map(
                              (port) => DropdownMenuItem(
                                value: port.port,
                                child: Text(
                                  '${port.port}  ·  ${port.description}',
                                  overflow: TextOverflow.ellipsis,
                                  maxLines: 1,
                                ),
                              ),
                            )
                            .toList(),
                        selectedItemBuilder: (context) => ports
                            .map(
                              (port) => Align(
                                alignment: Alignment.centerLeft,
                                child: Tooltip(
                                  message: '${port.port} · ${port.description}',
                                  child: Text(
                                    port.port,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                  ),
                                ),
                              ),
                            )
                            .toList(),
                        onChanged: connection.connected || busy
                            ? null
                            : onPortChanged,
                      ),
                    ),
                    OutlinedButton.icon(
                      onPressed: busy ? null : onRefreshPorts,
                      icon: const Icon(Icons.refresh, size: 18),
                      label: const Text('Scan ports'),
                    ),
                    FilledButton.icon(
                      onPressed: busy
                          ? null
                          : connection.connected
                          ? onDisconnect
                          : selectedPort == null
                          ? null
                          : onConnect,
                      icon: busy
                          ? const SizedBox.square(
                              dimension: 16,
                              child: CircularProgressIndicator(strokeWidth: 2),
                            )
                          : Icon(
                              connection.connected
                                  ? Icons.link_off
                                  : Icons.link,
                              size: 18,
                            ),
                      label: Text(
                        connection.connected ? 'Disconnect' : 'Connect',
                      ),
                    ),
                  ],
                ),
                if (connection.connected) ...[
                  const SizedBox(height: 15),
                  Wrap(
                    spacing: 20,
                    runSpacing: 8,
                    children: [
                      _ConnectionInfo(
                        label: 'PORT',
                        value: connection.port ?? 'Unknown',
                      ),
                      _ConnectionInfo(
                        label: 'NODE',
                        value:
                            connection.nodeId?.toString() ??
                            'Waiting for attach',
                      ),
                      _ConnectionInfo(
                        label: 'NETWORK',
                        value: connection.networkId ?? '—',
                      ),
                    ],
                  ),
                ],
              ],
            );
          },
        ),
      ),
    );
  }
}

class _ConnectionInfo extends StatelessWidget {
  const _ConnectionInfo({required this.label, required this.value});

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Text(
          '$label  ',
          style: const TextStyle(
            color: AppColors.textMuted,
            fontSize: 10,
            letterSpacing: .8,
          ),
        ),
        Text(
          value,
          style: const TextStyle(color: AppColors.textSecondary, fontSize: 12),
        ),
      ],
    );
  }
}
