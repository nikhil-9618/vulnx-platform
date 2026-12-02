import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../core/providers.dart';
import '../core/theme.dart';
import '../widgets/common.dart';

class DashboardScreen extends ConsumerWidget {
  const DashboardScreen({super.key});

  int _metric(Map<String, dynamic> data, String key) {
    final metrics = data['metrics'] as Map<String, dynamic>? ?? {};
    return (metrics[key] as num?)?.toInt() ?? 0;
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final dashboard = ref.watch(dashboardProvider);
    return RefreshIndicator(
      onRefresh: () async => ref.invalidate(dashboardProvider),
      child: dashboard.when(
        loading: () => const LoadingView(message: 'Loading security posture'),
        error: (error, _) => ListView(children: [ErrorRetry(error.toString(), onRetry: () => ref.invalidate(dashboardProvider))]),
        data: (data) {
          final findings = (data['recent_findings'] as List<dynamic>? ?? []);
          final assessments = (data['recent_assessments'] as List<dynamic>? ?? []);
          final actions = (data['recommended_actions'] as List<dynamic>? ?? []);
          final distribution = (data['severity_distribution'] as Map<String, dynamic>? ?? {});
          return ListView(
            padding: const EdgeInsets.fromLTRB(14, 10, 14, 24),
            children: [
              Container(
                padding: const EdgeInsets.all(16),
                decoration: BoxDecoration(
                  gradient: LinearGradient(colors: [kPrimary.withValues(alpha: 0.16), kSurface], begin: Alignment.topLeft, end: Alignment.bottomRight),
                  borderRadius: BorderRadius.circular(16),
                  border: Border.all(color: kPrimary.withValues(alpha: 0.2)),
                ),
                child: Row(
                  children: [
                    const Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text('Security posture', style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700)),
                          SizedBox(height: 4),
                          Text('Every number is read from persisted findings and assessments.',
                              style: TextStyle(fontSize: 10.5, color: kMuted, height: 1.5)),
                        ],
                      ),
                    ),
                    const SizedBox(width: 10),
                    IconButton(
                      tooltip: 'Ask the assistant',
                      onPressed: () => context.push('/assistant'),
                      icon: const Icon(Icons.auto_awesome, color: kPrimary),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 12),
              GridView.count(
                crossAxisCount: 2,
                shrinkWrap: true,
                physics: const NeverScrollableScrollPhysics(),
                mainAxisSpacing: 8,
                crossAxisSpacing: 8,
                childAspectRatio: 1.75,
                children: [
                  MetricTile(label: 'Critical', value: '${_metric(data, 'critical')}', icon: Icons.dangerous_outlined, color: kCritical),
                  MetricTile(label: 'High', value: '${_metric(data, 'high')}', icon: Icons.warning_amber_outlined, color: kHigh),
                  MetricTile(label: 'Medium', value: '${_metric(data, 'medium')}', icon: Icons.error_outline, color: kMedium),
                  MetricTile(label: 'Resolved', value: '${_metric(data, 'resolved')}', icon: Icons.check_circle_outline, color: kSuccess),
                  MetricTile(label: 'Assets', value: '${_metric(data, 'assets_total')}', icon: Icons.dns_outlined, color: kPrimary),
                  MetricTile(label: 'Assessments', value: '${_metric(data, 'assessments_total')}', icon: Icons.radar_outlined, color: kPrimary),
                ],
              ),
              const SizedBox(height: 14),
              SectionCard(
                title: 'Severity distribution',
                subtitle: 'Open findings across this organization',
                child: Padding(
                  padding: const EdgeInsets.all(14),
                  child: Column(
                    children: ['critical', 'high', 'medium', 'low'].map((severity) {
                      final count = (distribution[severity] as num?)?.toInt() ?? 0;
                      final total = distribution.values.fold<int>(0, (sum, value) => sum + ((value as num?)?.toInt() ?? 0));
                      return Padding(
                        padding: const EdgeInsets.only(bottom: 8),
                        child: Row(
                          children: [
                            SizedBox(width: 58, child: Text(severity.toUpperCase(), style: TextStyle(fontSize: 9, color: severityColor(severity), fontWeight: FontWeight.w700))),
                            Expanded(
                              child: ClipRRect(
                                borderRadius: BorderRadius.circular(4),
                                child: LinearProgressIndicator(
                                  value: total == 0 ? 0 : count / total,
                                  minHeight: 5,
                                  backgroundColor: kRaised,
                                  valueColor: AlwaysStoppedAnimation(severityColor(severity)),
                                ),
                              ),
                            ),
                            const SizedBox(width: 8),
                            SizedBox(width: 22, child: Text('$count', textAlign: TextAlign.right, style: const TextStyle(fontSize: 10, color: kMuted))),
                          ],
                        ),
                      );
                    }).toList(),
                  ),
                ),
              ),
              const SizedBox(height: 12),
              SectionCard(
                title: 'Recommended actions',
                subtitle: 'Highest contextual risk, not just highest severity',
                child: actions.isEmpty
                    ? const EmptyView(
                        title: 'No open findings',
                        description: 'Run an assessment on a verified, authorized asset. An empty list does not prove the app is secure.',
                        icon: Icons.shield_outlined,
                      )
                    : Column(
                        children: actions.take(5).map((row) {
                          final item = row as Map<String, dynamic>;
                          return ListTile(
                            dense: true,
                            title: Text(item['title']?.toString() ?? '', maxLines: 2, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 11.5)),
                            subtitle: Padding(
                              padding: const EdgeInsets.only(top: 4),
                              child: Wrap(spacing: 6, children: [
                                SeverityChip(item['severity']?.toString() ?? 'info'),
                                StatusChip(item['risk_priority']?.toString() ?? 'low',
                                    color: severityColor(item['risk_priority']?.toString() ?? 'low')),
                              ]),
                            ),
                            trailing: const Icon(Icons.chevron_right, size: 16, color: kMuted),
                            onTap: () => context.push('/finding/${item['id']}'),
                          );
                        }).toList(),
                      ),
              ),
              const SizedBox(height: 12),
              SectionCard(
                title: 'Recently discovered',
                subtitle: 'Newest findings across all assets',
                child: findings.isEmpty
                    ? const EmptyView(title: 'No findings yet', description: 'Findings appear after an assessment completes.', icon: Icons.bug_report_outlined)
                    : Column(
                        children: findings.take(6).map((row) {
                          final finding = row as Map<String, dynamic>;
                          return ListTile(
                            dense: true,
                            title: Text(finding['title']?.toString() ?? '', maxLines: 1, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 11.5)),
                            subtitle: Padding(
                              padding: const EdgeInsets.only(top: 3),
                              child: Text('${finding['status']} · risk ${(finding['risk_score'] as num?)?.round() ?? 0}/100',
                                  style: const TextStyle(fontSize: 9, color: kMuted)),
                            ),
                            leading: SeverityChip(finding['severity']?.toString() ?? 'info'),
                            trailing: const Icon(Icons.chevron_right, size: 16, color: kMuted),
                            onTap: () => context.push('/finding/${finding['id']}'),
                          );
                        }).toList(),
                      ),
              ),
              const SizedBox(height: 12),
              SectionCard(
                title: 'Assessment history',
                subtitle: 'Latest runs and outcomes',
                child: assessments.isEmpty
                    ? const EmptyView(title: 'No assessments', description: 'Create a passive baseline from the Scans tab.', icon: Icons.radar_outlined)
                    : Column(
                        children: assessments.take(5).map((row) {
                          final assessment = row as Map<String, dynamic>;
                          return ListTile(
                            dense: true,
                            title: Text(assessment['name']?.toString() ?? '', maxLines: 1, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 11.5)),
                            subtitle: Padding(
                              padding: const EdgeInsets.only(top: 3),
                              child: Text('${assessment['profile']} · ${assessment['finished_at'] ?? 'in progress'}',
                                  style: const TextStyle(fontSize: 9, color: kMuted)),
                            ),
                            trailing: StatusChip(assessment['state']?.toString() ?? '', color: stateColor(assessment['state']?.toString() ?? '')),
                          );
                        }).toList(),
                      ),
              ),
              const SizedBox(height: 14),
              const Text('A completed assessment does not guarantee that an application is secure.',
                  textAlign: TextAlign.center, style: TextStyle(fontSize: 9, color: kMuted)),
            ],
          );
        },
      ),
    );
  }
}
