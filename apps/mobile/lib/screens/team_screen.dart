import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../core/providers.dart';
import '../core/theme.dart';
import '../widgets/common.dart';

class TeamScreen extends ConsumerWidget {
  const TeamScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final team = ref.watch(teamProvider);
    return RefreshIndicator(
      onRefresh: () async => ref.invalidate(teamProvider),
      child: team.when(
        loading: () => const LoadingView(message: 'Loading team'),
        error: (error, _) => ListView(children: [ErrorRetry(error.toString(), onRetry: () => ref.invalidate(teamProvider))]),
        data: (members) {
          if (members.isEmpty) {
            return ListView(children: const [
              SizedBox(height: 60),
              EmptyView(title: 'No members visible', description: 'Your role may not allow viewing the team directory.', icon: Icons.groups_outlined),
            ]);
          }
          return ListView(
            padding: const EdgeInsets.all(14),
            children: [
              Text('${members.length} members', style: const TextStyle(fontSize: 11, color: kMuted)),
              const SizedBox(height: 10),
              ...members.map((member) => Container(
                    margin: const EdgeInsets.only(bottom: 8),
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: kSurface,
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(color: kBorder, width: 0.6),
                    ),
                    child: Row(
                      children: [
                        CircleAvatar(
                          radius: 17,
                          backgroundColor: kPrimary.withValues(alpha: 0.12),
                          child: Text(
                            member.fullName.isEmpty ? '?' : member.fullName.trim().split(' ').map((part) => part[0]).take(2).join().toUpperCase(),
                            style: const TextStyle(color: kPrimary, fontSize: 11, fontWeight: FontWeight.w600),
                          ),
                        ),
                        const SizedBox(width: 10),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(member.fullName, style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600)),
                              Text(member.email, style: const TextStyle(fontSize: 9.5, color: kMuted)),
                            ],
                          ),
                        ),
                        StatusChip(member.role.replaceAll('_', ' ')),
                      ],
                    ),
                  )),
              const SizedBox(height: 8),
              const Text('Invite, remove and change roles in the web console. Owners and security admins control approvals there.',
                  style: TextStyle(fontSize: 9.5, color: kMuted, height: 1.5)),
            ],
          );
        },
      ),
    );
  }
}
