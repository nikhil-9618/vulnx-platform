import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../core/auth_controller.dart';
import '../core/theme.dart';
import '../widgets/common.dart';

class ProfileScreen extends ConsumerWidget {
  const ProfileScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final auth = ref.watch(authControllerProvider);
    final user = auth.session?.user;
    final membership = auth.membership;
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Center(
          child: CircleAvatar(
            radius: 34,
            backgroundColor: kPrimary.withValues(alpha: 0.12),
            child: Text(
              user == null || user.fullName.isEmpty
                  ? '?'
                  : user.fullName.trim().split(' ').map((part) => part[0]).take(2).join().toUpperCase(),
              style: const TextStyle(color: kPrimary, fontSize: 20, fontWeight: FontWeight.w600),
            ),
          ),
        ),
        const SizedBox(height: 10),
        Center(child: Text(user?.fullName ?? 'Signed in', style: const TextStyle(fontSize: 17, fontWeight: FontWeight.w700))),
        Center(child: Text(user?.email ?? '', style: const TextStyle(fontSize: 10.5, color: kMuted))),
        const SizedBox(height: 18),
        SectionCard(
          title: 'Workspace',
          child: Column(
            children: [
              ListTile(dense: true, title: const Text('Organization', style: TextStyle(fontSize: 11)), trailing: Text(membership?.organizationName ?? '—', style: const TextStyle(fontSize: 11, color: kMuted))),
              ListTile(dense: true, title: const Text('Role', style: TextStyle(fontSize: 11)), trailing: Text(membership?.role.replaceAll('_', ' ') ?? '—', style: const TextStyle(fontSize: 11, color: kMuted))),
              ListTile(dense: true, title: const Text('Plan', style: TextStyle(fontSize: 11)), trailing: Text(membership?.planCode ?? '—', style: const TextStyle(fontSize: 11, color: kMuted))),
              ListTile(
                dense: true,
                title: const Text('Permissions', style: TextStyle(fontSize: 11)),
                trailing: Text('${auth.session?.permissions.length ?? 0} granted', style: const TextStyle(fontSize: 11, color: kMuted)),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        SectionCard(
          title: 'Account',
          child: Column(
            children: [
              ListTile(
                dense: true,
                leading: const Icon(Icons.shield_outlined, size: 18, color: kPrimary),
                title: const Text('Security settings', style: TextStyle(fontSize: 11.5)),
                subtitle: Text(user?.mfaEnabled == true ? 'MFA enabled' : 'MFA not enabled', style: const TextStyle(fontSize: 9, color: kMuted)),
                trailing: const Icon(Icons.chevron_right, size: 16, color: kMuted),
                onTap: () => context.push('/security'),
              ),
              ListTile(
                dense: true,
                leading: const Icon(Icons.notifications_outlined, size: 18, color: kPrimary),
                title: const Text('Notifications', style: TextStyle(fontSize: 11.5)),
                trailing: const Icon(Icons.chevron_right, size: 16, color: kMuted),
                onTap: () => context.push('/notifications'),
              ),
              ListTile(
                dense: true,
                leading: const Icon(Icons.business_outlined, size: 18, color: kPrimary),
                title: const Text('Switch organization', style: TextStyle(fontSize: 11.5)),
                trailing: const Icon(Icons.chevron_right, size: 16, color: kMuted),
                onTap: () => context.push('/organizations'),
              ),
              ListTile(
                dense: true,
                leading: const Icon(Icons.description_outlined, size: 18, color: kPrimary),
                title: const Text('Reports', style: TextStyle(fontSize: 11.5)),
                trailing: const Icon(Icons.chevron_right, size: 16, color: kMuted),
                onTap: () => context.push('/reports'),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        SectionCard(
          title: 'Session',
          child: ListTile(
            dense: true,
            leading: const Icon(Icons.logout, size: 18, color: kCritical),
            title: const Text('Sign out', style: TextStyle(fontSize: 11.5, color: kCritical)),
            subtitle: const Text('Revokes this device session', style: TextStyle(fontSize: 9, color: kMuted)),
            onTap: () async {
              final confirmed = await showDialog<bool>(
                context: context,
                builder: (dialogContext) => AlertDialog(
                  backgroundColor: kSurface,
                  title: const Text('Sign out?', style: TextStyle(fontSize: 16)),
                  content: const Text('The refresh token for this device will be revoked.', style: TextStyle(fontSize: 12, color: kMuted)),
                  actions: [
                    TextButton(onPressed: () => Navigator.pop(dialogContext, false), child: const Text('Cancel')),
                    FilledButton(onPressed: () => Navigator.pop(dialogContext, true), child: const Text('Sign out')),
                  ],
                ),
              );
              if (confirmed == true) {
                await ref.read(authControllerProvider.notifier).logout();
              }
            },
          ),
        ),
        const SizedBox(height: 14),
        const Text('VulnX mobile is a management client. Scans and approvals run through the server with explicit authorization.',
            textAlign: TextAlign.center, style: TextStyle(fontSize: 9, color: kMuted, height: 1.5)),
      ],
    );
  }
}
