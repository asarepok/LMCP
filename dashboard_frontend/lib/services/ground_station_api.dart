import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:web_socket_channel/web_socket_channel.dart';

import '../models/network_models.dart';
import '../models/serial_models.dart';

class GroundStationApi {
  GroundStationApi({http.Client? client, String? baseUrl})
    : _client = client ?? http.Client(),
      baseUrl =
          baseUrl ??
          const String.fromEnvironment(
            'API_BASE_URL',
            defaultValue: 'http://127.0.0.1:8000',
          );

  final http.Client _client;
  final String baseUrl;

  Uri _httpUri(String path) => Uri.parse('$baseUrl$path');

  Future<Map<String, dynamic>> _readResponse(
    Future<http.Response> pending,
  ) async {
    final response = await pending;
    final body = response.body.isEmpty
        ? <String, dynamic>{}
        : jsonDecode(response.body);
    if (response.statusCode < 200 || response.statusCode >= 300) {
      final detail = body is Map<String, dynamic> ? body['detail'] : null;
      throw GroundStationApiException(
        detail?.toString() ?? 'API returned HTTP ${response.statusCode}',
      );
    }
    if (body is! Map<String, dynamic>) {
      throw const GroundStationApiException(
        'API returned an unexpected response',
      );
    }
    return body;
  }

  Future<List<SerialPortInfo>> getPorts() async {
    final body = await _readResponse(
      _client.get(_httpUri('/api/serial/ports')),
    );
    final ports = body['ports'] as List<dynamic>? ?? const [];
    return ports
        .whereType<Map<String, dynamic>>()
        .map(SerialPortInfo.fromJson)
        .toList();
  }

  Future<ConnectionStatus> getConnectionStatus() async {
    final body = await _readResponse(
      _client.get(_httpUri('/api/serial/status')),
    );
    return ConnectionStatus.fromJson(body);
  }

  Future<NetworkState> getNetworkState() async {
    final body = await _readResponse(
      _client.get(_httpUri('/api/network/state')),
    );
    return NetworkState.fromJson(body);
  }

  Future<ConnectionStatus> connect(String port) async {
    final body = await _readResponse(
      _client.post(
        _httpUri('/api/serial/connect'),
        headers: const {'Content-Type': 'application/json'},
        body: jsonEncode({'port': port}),
      ),
    );
    return ConnectionStatus.fromJson(body);
  }

  Future<void> disconnect() async {
    await _readResponse(_client.delete(_httpUri('/api/serial/connect')));
  }

  WebSocketChannel openEvents() {
    final base = Uri.parse(baseUrl);
    final socketUri = base.replace(
      scheme: base.scheme == 'https' ? 'wss' : 'ws',
      path: '/api/serial/events',
      query: null,
      fragment: null,
    );
    return WebSocketChannel.connect(socketUri);
  }

  void close() => _client.close();
}

class GroundStationApiException implements Exception {
  const GroundStationApiException(this.message);

  final String message;

  @override
  String toString() => message;
}
