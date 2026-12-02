import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../core/api_client.dart';
import '../core/auth_controller.dart';
import '../core/providers.dart';
import '../core/theme.dart';
import '../widgets/common.dart';

class SecurityScreen extends ConsumerStatefulWidget {
  const SecurityScreen({super.key});

  @override
  ConsumerState<SecurityScreen> createState() => _SecurityScreenState();
}

class _SecurityScreenState extends ConsumerState<SecurityScreen> {
  Map<String, dynamic>? _setup;
  final _code = TextEditingController();
  final _password = TextEditingController();
  final _disableCode = TextEditingController();
  bool _busy = false;
  bool _biometric = false;
  bool _biometricAvailable = false;

  @override
  void initState() {
    super.initState();
    _loadBiometric();
  }

  Future<void> _loadBiometric() async {
    final store = ref.read(secureStoreProvider);
    final enabled = await store.biometricEnabled();
    final controller = ref.read(authControllerProvider.notifier);
    final available = await controller.biometricsAvailable();
    if (mounted) {
      setState(() {
        _biometric = enabled;
        _biometricAvailable = available;
      });
    }
  }

  @override
  void dispose() {
    _code.dispose();
    _password.dispose();
    _disableCode.dispose();
    super.dispose();
  }

  Future<void> _setupMfa() async {
    setState(() => _busy = true);
    try {
      final data = await ref.read(apiProvider).post('/auth/mfa/setup') as Map<String, dynamic>;
      if (mounted) setState(() => _setup = data);
    } catch (error) {
      if (mounted) showApiError(context, friendlyError(error));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _enableMfa() async {
    setState(() => _busy = true);
    try {
      await ref.read(apiProvider).post('/auth/mfa/enable', data: {'code': _code.text.trim()});
      await ref.read(authControllerProvider.notifier).refreshMe();
      if (mounted) {
        setState(() => _setup = null);
        _code.clear();
        ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('MFA enabled. Store your recovery codes offline.')));
      }
    } catch (error) {
      if (mounted) showApiError(context, friendlyError(error));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _disableMfa() async {
    if (_password.text.isEmpty) return;
    setState(() => _busy = true);
    try {
      await ref.read(apiProvider).post('/auth/mfa/disable', data: {
        'password': _password.text,
        if (_disableCode.text.trim().isNotEmpty) 'code': _disableCode.text.trim(),
      });
      await ref.read(authControllerProvider.notifier).refreshMe();
      if (mounted) {
        _password.clear();
        _disableCode.clear();
        ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('MFA disabled.')));
      }
    } catch (error) {
      if (mounted) showApiError(context, friendlyError(error));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _toggleBiometric(bool value) async {
    final store = ref.read(secureStoreProvider);
    if (!value) {
      await store.saveBiometric(false);
      if (mounted) setState(() => _biometric = false);
      return;
    }
    final ok = await ref.read(authControllerProvider.notifier).unlockWithBiometrics();
    if (!ok) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Biometric authentication was not confirmed.')));
      }
      return;
    }
    await store.saveBiometric(true);
    if (mounted) setState(() => _biometric = true);
  }

  @override
  Widget build(BuildContext context) {
    final auth = ref.watch(authControllerProvider);
    final sessions = ref.watch(sessionsProvider);
    final user = auth.session?.user;
    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        SectionCard(
          title: 'Multi-factor authentication',
          subtitle: 'TOTP authenticator app. Recovery codes are shown once.',
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: user == null
                ? const Text('Session unavailable', style: TextStyle(fontSize: 11, color: kMuted))
                : user.mfaEnabled
                    ? Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(children: [
                            const Icon(Icons.verified_user, size: 16, color: kSuccess),
                            const SizedBox(width: 6),
                            const Text('MFA is enabled', style: TextStyle(fontSize: 11.5, color: kSuccess)),
                          ]),
                          const SizedBox(height: 14),
                          TextField(controller: _password, obscureText: true, decoration: const InputDecoration(labelText: 'Password to disable')),
                          const SizedBox(height: 8),
                          TextField(controller: _disableCode, keyboardType: TextInputType.number, decoration: const InputDecoration(labelText: 'Current TOTP or recovery code (optional)')),
                          const SizedBox(height: 10),
                          OutlinedButton(
                            onPressed: _busy ? null : _disableMfa,
                            child: const Text('Disable MFA', style: TextStyle(color: kCritical)),
                          ),
                        ],
                      )
                    : _setup == null
                        ? Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              const Text('Protect your account with a time-based one-time password.',
                                  style: TextStyle(fontSize: 11, color: kMuted, height: 1.5)),
                              const SizedBox(height: 10),
                              FilledButton(onPressed: _busy ? null : _setupMfa, child: const Text('Set up MFA')),
                            ],
                          )
                        : Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              const Text('Enter this secret in your authenticator app, or open the URI.',
                                  style: TextStyle(fontSize: 10.5, color: kMuted)),
                              const SizedBox(height: 8),
                              SelectableText(_setup!['secret']?.toString() ?? '',
                                  style: const TextStyle(fontSize: 12, fontFamily: 'monospace', color: kPrimary)),
                              const SizedBox(height: 6),
                              SelectableText(_setup!['otpauth_uri']?.toString() ?? '',
                                  style: const TextStyle(fontSize: 8.5, fontFamily: 'monospace', color: kMuted)),
                              const SizedBox(height: 12),
                              const Text('Recovery codes (store offline)', style: TextStyle(fontSize: 9, color: kMuted, letterSpacing: 0.5)),
                              const SizedBox(height: 5),
                              Wrap(
                                spacing: 5,
                                runSpacing: 5,
                                children: ((_setup!['recovery_codes'] as List<dynamic>?) ?? [])
                                    .map((row) => Container(
                                          padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 3),
                                          decoration: BoxDecoration(border: Border.all(color: kBorder), borderRadius: BorderRadius.circular(4)),
                                          child: Text(row.toString(), style: const TextStyle(fontSize: 9, fontFamily: 'monospace')),
                                        ))
                                    .toList(),
                              ),
                              const SizedBox(height: 12),
                              TextField(
                                controller: _code,
                                keyboardType: TextInputType.number,
                                maxLength: 8,
                                decoration: const InputDecoration(labelText: '6-digit code', counterText: ''),
                              ),
                              const SizedBox(height: 10),
                              FilledButton(
                                onPressed: _busy ? null : _enableMfa,
                                child: _busy
                                    ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
                                    : const Text('Enable MFA'),
                              ),
                            ],
                          ),
          ),
        ),
        const SizedBox(height: 12),
        SectionCard(
          title: 'Biometric unlock',
          subtitle: _biometricAvailable ? 'Local device convenience gate; tokens stay in secure storage.' : 'Not supported on this device.',
          child: SwitchListTile(
            value: _biometric,
            onChanged: _biometricAvailable ? _toggleBiometric : null,
            title: const Text('Unlock with biometrics', style: TextStyle(fontSize: 11.5)),
            subtitle: const Text('Uses the device biometric prompt', style: TextStyle(fontSize: 9, color: kMuted)),
          ),
        ),
        const SizedBox(height: 12),
        SectionCard(
          title: 'Active sessions',
          subtitle: 'Refresh-token sessions with reuse detection',
          child: sessions.when(
            loading: () => const LoadingView(message: 'Loading sessions'),
            error: (error, _) => ErrorRetry(error.toString(), onRetry: () => ref.invalidate(sessionsProvider)),
            data: (items) {
              if (items.isEmpty) {
                return const EmptyView(title: 'No sessions reported', description: 'Sign in again if this looks wrong.', icon: Icons.devices_outlined);
              }
              return Column(
                children: items.map((session) {
                  return ListTile(
                    dense: true,
                    leading: Icon(session.current ? Icons.phone_android : Icons.devices_outlined, size: 18, color: session.current ? kPrimary : kMuted),
                    title: Text(session.current ? 'This device' : (session.userAgent ?? 'Unknown client'),
                        maxLines: 1, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 10.5)),
                    subtitle: Text('${session.ipAddress ?? 'IP unavailable'} · ${shortDate(session.createdAt)}',
                        style: const TextStyle(fontSize: 8.5, color: kMuted)),
                    trailing: session.current
                        ? const StatusChip('current', color: kPrimary)
                        : TextButton(
                            onPressed: () async {
                              try {
                                await ref.read(apiProvider).delete('/auth/sessions/${session.id}');
                                ref.invalidate(sessionsProvider);
                              } catch (error) {
                                if (context.mounted) showApiError(context, friendlyError(error));
                              }
                            },
                            child: const Text('Revoke', style: TextStyle(fontSize: 10, color: kCritical)),
                          ),
                  );
                }).toList(),
              );
            },
          ),
        ),
        const SizedBox(height: 12),
        SectionCard(
          title: 'Device session',
          child: ListTile(
            dense: true,
            leading: const Icon(Icons.logout, size: 18, color: kCritical),
            title: const Text('Sign out of this device', style: TextStyle(fontSize: 11.5, color: kCritical)),
            onTap: () => ref.read(authControllerProvider.notifier).logout(),
          ),
        ),
        const SizedBox(height: 12),
        const Text('Push notification delivery requires an FCM configuration and a registered device token. In-app notifications work without it.',
            textAlign: TextAlign.center, style: TextStyle(fontSize: 9, color: kMuted, height: 1.5)),
      ],
    );
  }
}
