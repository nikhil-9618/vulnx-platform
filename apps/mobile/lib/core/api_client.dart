import 'dart:io';

import 'package:dio/dio.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

const apiBaseUrl = String.fromEnvironment(
  'API_BASE_URL',
  defaultValue: 'http://10.0.2.2:8000/api/v1',
);

class SecureStore {
  static const _storage = FlutterSecureStorage(
    aOptions: AndroidOptions(encryptedSharedPreferences: true),
    iOptions: IOSOptions(accessibility: KeychainAccessibility.first_unlock),
  );

  static const _access = 'vulnx.access';
  static const _refresh = 'vulnx.refresh';
  static const _org = 'vulnx.org';
  static const _biometric = 'vulnx.biometric';

  Future<void> saveTokens(String access, String refresh) async {
    await _storage.write(key: _access, value: access);
    await _storage.write(key: _refresh, value: refresh);
  }

  Future<String?> readAccess() => _storage.read(key: _access);
  Future<String?> readRefresh() => _storage.read(key: _refresh);

  Future<void> saveOrganization(String? orgId) async {
    if (orgId == null) {
      await _storage.delete(key: _org);
    } else {
      await _storage.write(key: _org, value: orgId);
    }
  }

  Future<String?> readOrganization() => _storage.read(key: _org);

  Future<void> saveBiometric(bool enabled) => _storage.write(key: _biometric, value: enabled ? '1' : '0');
  Future<bool> biometricEnabled() async => (await _storage.read(key: _biometric)) == '1';

  Future<void> clear() async {
    await _storage.delete(key: _access);
    await _storage.delete(key: _refresh);
    await _storage.delete(key: _org);
  }
}

class ApiException implements Exception {
  final int status;
  final String message;
  final String? code;

  ApiException(this.status, this.message, {this.code});

  @override
  String toString() => message;
}

String friendlyError(Object error) {
  if (error is ApiException) return error.message;
  if (error is DioException) {
    final data = error.response?.data;
    if (data is Map && data['error'] is Map) {
      return (data['error'] as Map)['message']?.toString() ?? 'Request failed';
    }
    if (error.type == DioExceptionType.connectionError || error.type == DioExceptionType.connectionTimeout) {
      return 'Cannot reach the VulnX API. Check the connection and server address.';
    }
    return error.message ?? 'Request failed';
  }
  return 'Something went wrong. Please try again.';
}

class ApiClient {
  ApiClient(this.store);

  final SecureStore store;
  final Dio dio = Dio(BaseOptions(
    baseUrl: apiBaseUrl,
    connectTimeout: const Duration(seconds: 15),
    receiveTimeout: const Duration(seconds: 45),
    headers: {'Accept': 'application/json'},
    validateStatus: (status) => status != null && status < 500,
  ));
  final Dio _refreshDio = Dio(BaseOptions(baseUrl: apiBaseUrl, connectTimeout: const Duration(seconds: 15)));

  String? _access;
  String? _refresh;
  String? _org;
  bool _refreshing = false;

  String? get organizationId => _org;

  Future<void> restore() async {
    _access = await store.readAccess();
    _refresh = await store.readRefresh();
    _org = await store.readOrganization();
  }

  Future<void> setSession(String access, String refresh) async {
    _access = access;
    _refresh = refresh;
    await store.saveTokens(access, refresh);
  }

  Future<void> setOrganization(String? orgId) async {
    _org = orgId;
    await store.saveOrganization(orgId);
  }

  Future<void> clearSession() async {
    _access = null;
    _refresh = null;
    _org = null;
    await store.clear();
  }

  Options _options() => Options(headers: {
        if (_access != null) HttpHeaders.authorizationHeader: 'Bearer $_access',
        if (_org != null) 'X-Organization-Id': '$_org',
      });

  Future<dynamic> get(String path, {Map<String, dynamic>? query}) async {
    final response = await _send(() => dio.get(path, queryParameters: query, options: _options()));
    return response.data;
  }

  Future<dynamic> post(String path, {Object? data}) async {
    final response = await _send(() => dio.post(path, data: data, options: _options()));
    return response.data;
  }

  Future<dynamic> patch(String path, {Object? data}) async {
    final response = await _send(() => dio.patch(path, data: data, options: _options()));
    return response.data;
  }

  Future<dynamic> delete(String path, {Object? data}) async {
    final response = await _send(() => dio.delete(path, data: data, options: _options()));
    return response.data;
  }

  Future<Response<dynamic>> _send(Future<Response<dynamic>> Function() request) async {
    Response<dynamic> response;
    try {
      response = await request();
    } on DioException catch (error) {
      throw ApiException(error.response?.statusCode ?? 0, friendlyError(error));
    }
    if (response.statusCode == 401 && _refresh != null) {
      final refreshed = await _refreshSession();
      if (refreshed) {
        try {
          response = await request();
        } on DioException catch (error) {
          throw ApiException(error.response?.statusCode ?? 0, friendlyError(error));
        }
      }
    }
    _ensureOk(response);
    return response;
  }

  Future<bool> _refreshSession() async {
    if (_refreshing) return false;
    _refreshing = true;
    try {
      final response = await _refreshDio.post('/auth/refresh', data: {'refresh_token': _refresh});
      if (response.statusCode != 200) return false;
      final data = response.data as Map<String, dynamic>;
      await setSession(data['access_token'] as String, data['refresh_token'] as String);
      return true;
    } catch (_) {
      await clearSession();
      return false;
    } finally {
      _refreshing = false;
    }
  }

  /// Throws [ApiException] for a non-2xx response without attempting a token refresh.
  /// Used by unauthenticated auth calls (login, MFA challenge) where a 401 is an
  /// expected credential error rather than an expired session.
  void ensureOk(Response<dynamic> response) => _ensureOk(response);

  void _ensureOk(Response<dynamic> response) {
    final status = response.statusCode ?? 0;
    if (status >= 200 && status < 300) return;
    final data = response.data;
    String message = 'Request failed ($status)';
    String? code;
    if (data is Map && data['error'] is Map) {
      final error = data['error'] as Map;
      message = error['message']?.toString() ?? message;
      code = error['code']?.toString();
    }
    throw ApiException(status, message, code: code);
  }

  Future<String> downloadReport(String id, String filename) async {
    final directory = await _reportDirectory();
    final path = '${directory.path}/$filename';
    final response = await dio.download('/reports/$id/download', path, options: _options());
    if ((response.statusCode ?? 0) >= 400) {
      throw ApiException(response.statusCode ?? 0, 'Could not download report');
    }
    return path;
  }

  Future<Directory> _reportDirectory() async {
    // Imported lazily to keep this file testable without platform channels.
    final base = Directory.systemTemp;
    final directory = Directory('${base.path}/vulnx-reports');
    if (!await directory.exists()) {
      await directory.create(recursive: true);
    }
    return directory;
  }
}
