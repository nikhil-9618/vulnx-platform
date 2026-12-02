import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../core/providers.dart';
import '../core/theme.dart';
import '../widgets/common.dart';

class ProjectsScreen extends ConsumerWidget {
  const ProjectsScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final projects = ref.watch(projectsProvider);
    return RefreshIndicator(
      onRefresh: () async => ref.invalidate(projectsProvider),
      child: projects.when(
        loading: () => const LoadingView(message: 'Loading projects'),
        error: (error, _) => ListView(children: [ErrorRetry(error.toString(), onRetry: () => ref.invalidate(projectsProvider))]),
        data: (items) {
          if (items.isEmpty) {
            return ListView(children: const [
              SizedBox(height: 60),
              EmptyView(
                title: 'No projects',
                description: 'Create a project in the web console to group assets, assessments and findings.',
                icon: Icons.folder_outlined,
              ),
            ]);
          }
          return ListView.separated(
            padding: const EdgeInsets.all(14),
            itemCount: items.length,
            separatorBuilder: (_, __) => const SizedBox(height: 8),
            itemBuilder: (context, index) {
              final project = items[index];
              return Container(
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: kSurface,
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(color: kBorder, width: 0.6),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Expanded(child: Text(project.name, style: const TextStyle(fontSize: 13.5, fontWeight: FontWeight.w600))),
                        Text(project.key, style: const TextStyle(fontSize: 9, color: kMuted, letterSpacing: 1)),
                      ],
                    ),
                    if (project.description != null) ...[
                      const SizedBox(height: 4),
                      Text(project.description!, maxLines: 2, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 10.5, color: kMuted, height: 1.5)),
                    ],
                    const SizedBox(height: 12),
                    Row(
                      children: [
                        _stat('Assets', '${project.assets}'),
                        _stat('Scans', '${project.assessments}'),
                        _stat('Open', '${project.openFindings}', color: project.openFindings > 0 ? kHigh : null),
                        _stat('Critical', '${project.critical}', color: project.critical > 0 ? kCritical : null),
                      ],
                    ),
                  ],
                ),
              );
            },
          );
        },
      ),
    );
  }

  Widget _stat(String label, String value, {Color? color}) {
    return Expanded(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(label.toUpperCase(), style: const TextStyle(fontSize: 8, color: kMuted, letterSpacing: 0.5)),
          const SizedBox(height: 2),
          Text(value, style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600, color: color ?? const Color(0xFFE2E8F0))),
        ],
      ),
    );
  }
}
