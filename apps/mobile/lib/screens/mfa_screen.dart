import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../core/auth_controller.dart';
import '../core/theme.dart';

class MfaScreen extends ConsumerStatefulWidget {
  const MfaScreen({super.key});

  @override
  ConsumerState<MfaScreen> createState() => _MfaScreenState();
}

class _MfaScreenState extends ConsumerState<MfaScreen> {
  final _code = TextEditingController();
  bool _busy = false;

  @override
  void dispose() {
    _code.dispose();
    super.dispose();
  }

  Future<void> _verify() async {
    setState(() => _busy = true);
    await ref.read(authControllerProvider.notifier).verifyMfa(_code.text);
    if (mounted) setState(() => _busy = false);
  }

  @override
  Widget build(BuildContext context) {
    final auth = ref.watch(authControllerProvider);
    return Scaffold(
      body: SafeArea(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisAlignment: MainAxisAlignment.center,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Icon(Icons.lock_outline, size: 34, color: kPrimary),
              const SizedBox(height: 18),
              const Text('Two-factor verification', style: TextStyle(fontSize: 22, fontWeight: FontWeight.w700)),
              const SizedBox(height: 6),
              const Text('Enter the 6-digit code from your authenticator app, or a recovery code.',
                  style: TextStyle(fontSize: 12, color: kMuted, height: 1.5)),
              const SizedBox(height: 24),
              TextField(
                controller: _code,
                keyboardType: TextInputType.number,
                autofillHints: const [AutofillHints.oneTimeCode],
                maxLength: 14,
                autofocus: true,
                decoration: const InputDecoration(labelText: 'Authentication code', counterText: ''),
              ),
              if (auth.error != null) ...[
                const SizedBox(height: 8),
                Text(auth.error!, style: const TextStyle(color: kCritical, fontSize: 11)),
              ],
              const SizedBox(height: 16),
              FilledButton(
                onPressed: _busy || _code.text.trim().length < 6 ? null : _verify,
                child: _busy
                    ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
                    : const Text('Verify and continue'),
              ),
              const SizedBox(height: 10),
              TextButton(
                onPressed: () async {
                  await ref.read(authControllerProvider.notifier).logout();
                },
                child: const Text('Use a different account'),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
