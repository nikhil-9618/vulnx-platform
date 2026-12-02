import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../core/auth_controller.dart';
import '../core/theme.dart';

class OrganizationScreen extends ConsumerWidget {
  const OrganizationScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final auth = ref.watch(authControllerProvider);
    final memberships = auth.session?.memberships ?? [];
    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        const Text('Switch workspace', style: TextStyle(fontSize: 20, fontWeight: FontWeight.w700)),
        const SizedBox(height: 4),
        const Text('Access is verified server-side on every request. Switching clears cached screens.',
            style: TextStyle(fontSize: 11, color: kMuted, height: 1.5)),
        const SizedBox(height: 16),
        ...memberships.map((membership) {
          final active = membership.organizationId == auth.organizationId;
          return Padding(
            padding: const EdgeInsets.only(bottom: 8),
            child: InkWell(
              borderRadius: BorderRadius.circular(12),
              onTap: () async {
                if (active) return;
                await ref.read(authControllerProvider.notifier).selectOrganization(membership);
                if (context.mounted) context.pop();
              },
              child: Container(
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: active ? kPrimary.withValues(alpha: 0.08) : kSurface,
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(color: active ? kPrimary.withValues(alpha: 0.45) : kBorder),
                ),
                child: Row(
                  children: [
                    CircleAvatar(
                      radius: 18,
                      backgroundColor: kPrimary.withValues(alpha: 0.15),
                      child: Text(membership.organizationName.isEmpty ? '?' : membership.organizationName[0].toUpperCase(),
                          style: const TextStyle(color: kPrimary, fontSize: 14)),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(membership.organizationName, style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600)),
                          const SizedBox(height: 2),
                          Text('${membership.role.replaceAll('_', ' ')} · ${membership.planCode}',
                              style: const TextStyle(fontSize: 10, color: kMuted)),
                        ],
                      ),
                    ),
                    if (active) const Icon(Icons.check_circle, size: 18, color: kPrimary),
                  ],
                ),
              ),
            ),
          );
        }),
        const SizedBox(height: 10),
        const Text('To create another organization, use the web console. Invitations are accepted there as well.',
            style: TextStyle(fontSize: 10, color: kMuted, height: 1.5)),
        const SizedBox(height: 22),
        OutlinedButton.icon(
          onPressed: () async {
            await ref.read(authControllerProvider.notifier).logout();
          },
          icon: const Icon(Icons.logout, size: 17),
          label: const Text('Sign out'),
        ),
      ],
    );
  }
}
