import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:web_socket_channel/web_socket_channel.dart';

import '../app_theme.dart';
import '../models/network_models.dart';
import '../models/serial_models.dart';
import '../services/ground_station_api.dart';
import '../widgets/connection_panel.dart';
import '../widgets/connection_status_badge.dart';
import '../widgets/dashboard_heading.dart';
import '../widgets/mesh_health_section.dart';
import '../widgets/telemetry_notice.dart';

class DashboardScreen extends StatefulWidget {
  const DashboardScreen({super.key});

  @override
  State<DashboardScreen> createState() => _DashboardScreenState();
}

class _DashboardScreenState extends State<DashboardScreen> {
  final GroundStationApi _api = GroundStationApi();
  List<SerialPortInfo> _ports = [];
  String? _selectedPort;
  ConnectionStatus _connection = ConnectionStatus.disconnected();
  NetworkState _network = NetworkState.empty();
  WebSocketChannel? _channel;
  StreamSubscription<dynamic>? _eventSubscription;
  String? _apiError;
  bool _loading = true;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    unawaited(_refresh());
    _listenForEvents();
  }

  Future<void> _refresh() async {
    setState(() => _loading = true);
    try {
      final ports = await _api.getPorts();
      final connection = await _api.getConnectionStatus();
      final network = await _api.getNetworkState();
      if (!mounted) return;
      setState(() {
        _ports = ports;
        _connection = connection;
        _network = network;
        if (_selectedPort == null ||
            !ports.any((port) => port.port == _selectedPort)) {
          _selectedPort =
              connection.port ?? (ports.isEmpty ? null : ports.first.port);
        }
        _apiError = null;
        _loading = false;
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _apiError = error.toString();
        _loading = false;
      });
    }
  }

  void _listenForEvents() {
    try {
      _channel = _api.openEvents();
      _eventSubscription = _channel!.stream.listen(
        _handleEvent,
        onError: (Object error) {
          if (mounted) setState(() => _apiError = 'Live updates: $error');
        },
        onDone: () {
          if (mounted && _connection.connected) {
            setState(() => _apiError = 'Live updates disconnected');
          }
        },
      );
    } catch (error) {
      _apiError = 'Could not start live updates: $error';
    }
  }

  void _handleEvent(dynamic message) {
    try {
      final decoded = jsonDecode(message as String);
      if (decoded is! Map<String, dynamic> || decoded['type'] != 'state') {
        return;
      }
      final connectionJson = decoded['connection'];
      final networkJson = decoded['network'];
      if (connectionJson is! Map<String, dynamic> ||
          networkJson is! Map<String, dynamic>) {
        return;
      }
      if (!mounted) return;
      setState(() {
        _connection = ConnectionStatus.fromJson(connectionJson);
        _network = NetworkState.fromJson(networkJson);
        _apiError = null;
      });
    } catch (error) {
      if (mounted) {
        setState(() => _apiError = 'Could not read live update: $error');
      }
    }
  }

  Future<void> _connect() async {
    final port = _selectedPort;
    if (port == null) return;
    setState(() {
      _busy = true;
      _apiError = null;
    });
    try {
      final connection = await _api.connect(port);
      if (!mounted) return;
      setState(() => _connection = connection);
      await _refreshNetwork();
    } catch (error) {
      if (mounted) setState(() => _apiError = error.toString());
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _disconnect() async {
    setState(() {
      _busy = true;
      _apiError = null;
    });
    try {
      await _api.disconnect();
      if (!mounted) return;
      setState(() {
        _connection = ConnectionStatus.disconnected();
        _network = NetworkState.empty();
      });
    } catch (error) {
      if (mounted) setState(() => _apiError = error.toString());
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _refreshNetwork() async {
    try {
      final network = await _api.getNetworkState();
      if (mounted) setState(() => _network = network);
    } catch (error) {
      if (mounted) setState(() => _apiError = error.toString());
    }
  }

  @override
  void dispose() {
    _eventSubscription?.cancel();
    _channel?.sink.close();
    _api.close();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final attached = _connection.attached && _network.attached;
    final error = _apiError ?? _connection.error ?? _network.lastError;
    return Scaffold(
      appBar: AppBar(
        titleSpacing: 28,
        title: const Row(
          children: [
            Icon(Icons.radar, color: AppColors.accent),
            SizedBox(width: 10),
            Text('LMCP Ground Station'),
          ],
        ),
        actions: [
          ConnectionStatusBadge(
            label: attached
                ? 'ATTACHED'
                : _connection.connected
                ? 'USB CONNECTED'
                : 'OFFLINE',
            active: attached,
          ),
          const SizedBox(width: 24),
        ],
        bottom: const PreferredSize(
          preferredSize: Size.fromHeight(1),
          child: Divider(height: 1),
        ),
      ),
      body: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 1360),
          child: ListView(
            padding: const EdgeInsets.fromLTRB(28, 26, 28, 40),
            children: [
              DashboardHeading(onRefresh: _refresh, loading: _loading),
              const SizedBox(height: 22),
              ConnectionPanel(
                ports: _ports,
                selectedPort: _selectedPort,
                connection: _connection,
                busy: _busy,
                onPortChanged: (value) => setState(() => _selectedPort = value),
                onRefreshPorts: _refresh,
                onConnect: _connect,
                onDisconnect: _disconnect,
              ),
              const SizedBox(height: 18),
              const TelemetryNotice(),
              const SizedBox(height: 30),
              MeshHealthSection(
                network: _network,
                attached: attached,
                error: error,
              ),
              const SizedBox(height: 28),
              const Text(
                'Flight data and session export are not available from the current backend API.',
                textAlign: TextAlign.center,
                style: TextStyle(color: AppColors.textMuted, fontSize: 12),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
