import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../core/api_client.dart';
import '../core/providers.dart';
import '../core/theme.dart';
import '../widgets/common.dart';

class NotificationsScreen extends ConsumerWidget {
  const NotificationsScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final notifications = ref.watch(notificationsProvider);
    return Scaffold(
      backgroundColor: Colors.transparent,
      floatingActionButton: TextButton.icon(
        onPressed: () async {
          try {
            await ref.read(apiProvider).post('/notifications/read-all');
            ref.invalidate(notificationsProvider);
            ref.invalidate(unreadProvider);
          } catch (error) {
            if (context.mounted) showApiError(context, friendlyError(error));
          }
        },
        icon: const Icon(Icons.done_all, size: 16),
        label: const Text('Mark all read', style: TextStyle(fontSize: 11)),
      ),
      body: RefreshIndicator(
        onRefresh: () async {
          ref.invalidate(notificationsProvider);
          ref.invalidate(unreadProvider);
        },
        child: notifications.when(
          loading: () => const LoadingView(message: 'Loading notifications'),
          error: (error, _) => ListView(children: [ErrorRetry(error.toString(), onRetry: () => ref.invalidate(notificationsProvider))]),
          data: (items) {
            if (items.isEmpty) {
              return ListView(children: const [
                SizedBox(height: 70),
                EmptyView(
                  title: 'You are all caught up',
                  description: 'Critical findings, completed scans and security events will appear here.',
                  icon: Icons.notifications_none,
                ),
              ]);
            }
            return ListView.separated(
              padding: const EdgeInsets.fromLTRB(14, 12, 14, 80),
              itemCount: items.length,
              separatorBuilder: (_, __) => const SizedBox(height: 7),
              itemBuilder: (context, index) {
                final item = items[index];
                return InkWell(
                  borderRadius: BorderRadius.circular(10),
                  onTap: () async {
                    if (item.unread) {
                      try {
                        await ref.read(apiProvider).post('/notifications/${item.id}/read');
                        ref.invalidate(notificationsProvider);
                        ref.invalidate(unreadProvider);
                      } catch (_) {
                        // Navigation should not be blocked by a read receipt failure.
                      }
                    }
                    if (!context.mounted) return;
                    final link = item.link;
                    if (link != null && link.startsWith('/findings/')) {
                      context.push('/finding/${link.split('/').last}');
                    } else if (link != null && link.startsWith('/assessments')) {
                      context.go('/assessments');
                    }
                  },
                  child: Container(
                    padding: const EdgeInsets.all(13),
                    decoration: BoxDecoration(
                      color: item.unread ? kPrimary.withValues(alpha: 0.05) : kSurface,
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(color: item.unread ? kPrimary.withValues(alpha: 0.25) : kBorder, width: 0.6),
                    ),
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Container(
                          margin: const EdgeInsets.only(top: 4),
                          width: 7,
                          height: 7,
                          decoration: BoxDecoration(
                            shape: BoxShape.circle,
                            color: item.unread ? kPrimary : kBorder,
                          ),
                        ),
                        const SizedBox(width: 9),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(item.title, style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600)),
                              const SizedBox(height: 3),
                              Text(item.body, style: const TextStyle(fontSize: 10.5, color: kMuted, height: 1.5)),
                              const SizedBox(height: 6),
                              Text('${item.type} · ${shortDate(item.createdAt)}',
                                  style: const TextStyle(fontSize: 8.5, color: kMuted)),
                            ],
                          ),
                        ),
                      ],
                    ),
                  ),
                );
              },
            );
          },
        ),
      ),
    );
  }
}
