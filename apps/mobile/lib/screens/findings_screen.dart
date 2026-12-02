import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../core/providers.dart';
import '../core/theme.dart';
import '../widgets/common.dart';

class FindingsScreen extends ConsumerStatefulWidget {
  const FindingsScreen({super.key});

  @override
  ConsumerState<FindingsScreen> createState() => _FindingsScreenState();
}

class _FindingsScreenState extends ConsumerState<FindingsScreen> {
  String? _severity;

  @override
  Widget build(BuildContext context) {
    final findings = ref.watch(findingsProvider(_severity));
    return Column(
      children: [
        SizedBox(
          height: 48,
          child: ListView(
            scrollDirection: Axis.horizontal,
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
            children: [
              for (final option in <String?>[null, 'critical', 'high', 'medium', 'low'])
                Padding(
                  padding: const EdgeInsets.only(right: 6),
                  child: ChoiceChip(
                    label: Text(option == null ? 'All' : option.toUpperCase(), style: TextStyle(fontSize: 9.5, color: _severity == option ? kBackground : kMuted)),
                    selected: _severity == option,
                    selectedColor: option == null ? kPrimary : severityColor(option),
                    backgroundColor: kSurface,
                    side: const BorderSide(color: kBorder),
                    onSelected: (_) => setState(() => _severity = option),
                  ),
                ),
            ],
          ),
        ),
        Expanded(
          child: RefreshIndicator(
            onRefresh: () async => ref.invalidate(findingsProvider(_severity)),
            child: findings.when(
              loading: () => const LoadingView(message: 'Loading findings'),
              error: (error, _) => ListView(children: [ErrorRetry(error.toString(), onRetry: () => ref.invalidate(findingsProvider(_severity)))]),
              data: (items) {
                if (items.isEmpty) {
                  return ListView(children: const [
                    SizedBox(height: 50),
                    EmptyView(
                      title: 'No findings match',
                      description: 'Findings appear only after an authorized assessment has run. An empty list is not proof of security.',
                      icon: Icons.bug_report_outlined,
                    ),
                  ]);
                }
                return ListView.separated(
                  padding: const EdgeInsets.fromLTRB(14, 4, 14, 24),
                  itemCount: items.length,
                  separatorBuilder: (_, __) => const SizedBox(height: 7),
                  itemBuilder: (context, index) {
                    final finding = items[index];
                    return InkWell(
                      borderRadius: BorderRadius.circular(12),
                      onTap: () => context.push('/finding/${finding.id}'),
                      child: Container(
                        padding: const EdgeInsets.all(13),
                        decoration: BoxDecoration(
                          color: kSurface,
                          borderRadius: BorderRadius.circular(12),
                          border: Border.all(color: kBorder, width: 0.6),
                        ),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Row(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Expanded(
                                  child: Text(finding.title, maxLines: 2, overflow: TextOverflow.ellipsis,
                                      style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600, height: 1.4)),
                                ),
                                const SizedBox(width: 8),
                                SeverityChip(finding.severity),
                              ],
                            ),
                            const SizedBox(height: 6),
                            Text('${finding.assetName ?? 'Asset'} · ${finding.engine}${finding.cweId != null ? ' · ${finding.cweId}' : ''}',
                                maxLines: 1, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 9, color: kMuted)),
                            const SizedBox(height: 8),
                            Row(
                              children: [
                                StatusChip(finding.status.replaceAll('_', ' ')),
                                const SizedBox(width: 6),
                                StatusChip('risk ${finding.riskScore.round()}', color: severityColor(finding.riskPriority)),
                                const Spacer(),
                                const Icon(Icons.chevron_right, size: 15, color: kMuted),
                              ],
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
        ),
      ],
    );
  }
}
