import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:local_auth/local_auth.dart';

import 'api_client.dart';
import 'models.dart';
import 'providers.dart';

enum AuthStatus { booting, unauthenticated, mfaRequired, authenticated }

class AuthState {
  final AuthStatus status;
  final Session? session;
  final String? organizationId;
  final String? challengeToken;
  final String? error;

  const AuthState({
    required this.status,
    this.session,
    this.organizationId,
    this.challengeToken,
    this.error,
  });

  Membership? get membership {
    final list = session?.memberships ?? [];
    if (list.isEmpty) return null;
    return list.firstWhere(
      (item) => item.organizationId == organizationId,
      orElse: () => list.first,
    );
  }

  bool can(String permission) => session?.can(permission) ?? false;

  AuthState copyWith({
    AuthStatus? status,
    Session? session,
    String? organizationId,
    String? challengeToken,
    String? error,
    bool clearError = false,
  }) =>
      AuthState(
        status: status ?? this.status,
        session: session ?? this.session,
        organizationId: organizationId ?? this.organizationId,
        challengeToken: challengeToken ?? this.challengeToken,
        error: clearError ? null : (error ?? this.error),
      );
}

final authControllerProvider = StateNotifierProvider<AuthController, AuthState>((ref) {
  return AuthController(ref.watch(apiProvider));
});

class AuthController extends StateNotifier<AuthState> {
  AuthController(this.api) : super(const AuthState(status: AuthStatus.booting)) {
    bootstrap();
  }

  final ApiClient api;
  final LocalAuthentication _biometrics = LocalAuthentication();

  Future<void> bootstrap() async {
    await api.restore();
    final refresh = await api.store.readRefresh();
    if (refresh == null) {
      state = const AuthState(status: AuthStatus.unauthenticated);
      return;
    }
    try {
      final data = await api.get('/auth/me') as Map<String, dynamic>;
      final session = Session.fromJson(data);
      final orgId = api.organizationId ?? (session.memberships.isNotEmpty ? session.memberships.first.organizationId : null);
      if (orgId != null) await api.setOrganization(orgId);
      state = AuthState(status: AuthStatus.authenticated, session: session, organizationId: orgId);
    } catch (_) {
      await api.clearSession();
      state = const AuthState(status: AuthStatus.unauthenticated);
    }
  }

  Future<bool> login(String email, String password) async {
    state = state.copyWith(clearError: true);
    try {
      final response = await api.dio.post('/auth/login', data: {'email': email.trim(), 'password': password});
      api.ensureOk(response);
      final data = response.data as Map<String, dynamic>;
      if (data['mfa_required'] == true) {
        state = AuthState(status: AuthStatus.mfaRequired, challengeToken: data['challenge_token'] as String?);
        return true;
      }
      await _completeLogin(data);
      return true;
    } catch (error) {
      state = state.copyWith(error: friendlyError(error));
      return false;
    }
  }

  Future<bool> verifyMfa(String code) async {
    final challenge = state.challengeToken;
    if (challenge == null) return false;
    try {
      final response = await api.dio.post('/auth/mfa/verify', data: {'challenge_token': challenge, 'code': code.trim()});
      api.ensureOk(response);
      await _completeLogin(response.data as Map<String, dynamic>);
      return true;
    } catch (error) {
      state = state.copyWith(error: friendlyError(error));
      return false;
    }
  }

  Future<bool> register({required String fullName, required String email, required String password, String? organization}) async {
    state = state.copyWith(clearError: true);
    try {
      final response = await api.dio.post('/auth/register', data: {
        'full_name': fullName.trim(),
        'email': email.trim(),
        'password': password,
        if (organization != null && organization.trim().isNotEmpty) 'organization_name': organization.trim(),
      });
      api.ensureOk(response);
      await _completeLogin(response.data as Map<String, dynamic>);
      return true;
    } catch (error) {
      state = state.copyWith(error: friendlyError(error));
      return false;
    }
  }

  Future<void> _completeLogin(Map<String, dynamic> data) async {
    await api.setSession(data['access_token'] as String, data['refresh_token'] as String);
    final session = Session.fromJson(data);
    final orgId = session.memberships.isNotEmpty ? session.memberships.first.organizationId : null;
    if (orgId != null) await api.setOrganization(orgId);
    state = AuthState(status: AuthStatus.authenticated, session: session, organizationId: orgId);
  }

  Future<void> selectOrganization(Membership membership) async {
    await api.setOrganization(membership.organizationId);
    state = state.copyWith(organizationId: membership.organizationId);
    await refreshMe();
  }

  Future<void> refreshMe() async {
    try {
      final data = await api.get('/auth/me') as Map<String, dynamic>;
      state = state.copyWith(session: Session.fromJson(data));
    } catch (error) {
      state = state.copyWith(error: friendlyError(error));
    }
  }

  Future<void> logout() async {
    try {
      await api.post('/auth/logout', data: {'refresh_token': await api.store.readRefresh(), 'all_sessions': false});
    } catch (_) {
      // Best effort; clear local state regardless.
    }
    await api.clearSession();
    state = const AuthState(status: AuthStatus.unauthenticated);
  }

  Future<bool> biometricsAvailable() async {
    try {
      return await _biometrics.canCheckBiometrics || await _biometrics.isDeviceSupported();
    } catch (_) {
      return false;
    }
  }

  Future<bool> unlockWithBiometrics() async {
    try {
      return await _biometrics.authenticate(
        localizedReason: 'Unlock VulnX to view your security workspace',
        options: const AuthenticationOptions(biometricOnly: true, stickyAuth: true),
      );
    } catch (_) {
      return false;
    }
  }

  Map<String, dynamic> encodePushToken(String token) => {'token': token, 'platform': 'mobile'};
  String debugSnapshot() => jsonEncode({'status': state.status.name, 'org': state.organizationId});
}
