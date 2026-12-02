import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../core/auth_controller.dart';
import '../core/theme.dart';

class RegisterScreen extends ConsumerStatefulWidget {
  const RegisterScreen({super.key});

  @override
  ConsumerState<RegisterScreen> createState() => _RegisterScreenState();
}

class _RegisterScreenState extends ConsumerState<RegisterScreen> {
  final _name = TextEditingController();
  final _email = TextEditingController();
  final _organization = TextEditingController();
  final _password = TextEditingController();
  bool _busy = false;

  @override
  void dispose() {
    _name.dispose();
    _email.dispose();
    _organization.dispose();
    _password.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    if (_name.text.trim().length < 2 || !_email.text.contains('@') || _password.text.length < 12) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Use your full name, a valid email and a 12+ character password.')),
      );
      return;
    }
    setState(() => _busy = true);
    final ok = await ref.read(authControllerProvider.notifier).register(
          fullName: _name.text,
          email: _email.text,
          password: _password.text,
          organization: _organization.text,
        );
    if (mounted) {
      setState(() => _busy = false);
      if (ok) context.go('/dashboard');
    }
  }

  @override
  Widget build(BuildContext context) {
    final auth = ref.watch(authControllerProvider);
    return Scaffold(
      appBar: AppBar(title: const Text('Create account')),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(24, 12, 24, 24),
          children: [
            const Text('Start with the free plan', style: TextStyle(fontSize: 20, fontWeight: FontWeight.w700)),
            const SizedBox(height: 4),
            const Text('No card required. You can invite teammates after creating the workspace.',
                style: TextStyle(fontSize: 11.5, color: kMuted, height: 1.5)),
            const SizedBox(height: 22),
            TextField(controller: _name, textCapitalization: TextCapitalization.words, decoration: const InputDecoration(labelText: 'Full name')),
            const SizedBox(height: 11),
            TextField(
              controller: _email,
              keyboardType: TextInputType.emailAddress,
              autocorrect: false,
              decoration: const InputDecoration(labelText: 'Work email'),
            ),
            const SizedBox(height: 11),
            TextField(controller: _organization, decoration: const InputDecoration(labelText: 'Workspace name', hintText: 'Acme Security')),
            const SizedBox(height: 11),
            TextField(
              controller: _password,
              obscureText: true,
              decoration: const InputDecoration(labelText: 'Password', helperText: 'At least 12 characters, three character classes'),
            ),
            if (auth.error != null) ...[
              const SizedBox(height: 10),
              Text(auth.error!, style: const TextStyle(color: kCritical, fontSize: 11)),
            ],
            const SizedBox(height: 18),
            FilledButton(
              onPressed: _busy ? null : _submit,
              child: _busy
                  ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
                  : const Text('Create workspace'),
            ),
            const SizedBox(height: 10),
            TextButton(onPressed: () => context.go('/login'), child: const Text('Already have an account? Sign in')),
            const SizedBox(height: 16),
            const Text('By creating a workspace you agree to test only assets you own or are authorized to assess.',
                textAlign: TextAlign.center, style: TextStyle(fontSize: 9.5, color: kMuted, height: 1.5)),
          ],
        ),
      ),
    );
  }
}
