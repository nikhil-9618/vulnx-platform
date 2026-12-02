import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../core/api_client.dart';
import '../core/providers.dart';
import '../core/theme.dart';
import '../widgets/common.dart';

class AssessmentsScreen extends ConsumerStatefulWidget {
  const AssessmentsScreen({super.key});

  @override
  ConsumerState<AssessmentsScreen> createState() => _AssessmentsScreenState();
}

class _AssessmentsScreenState extends ConsumerState<AssessmentsScreen> {
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    _timer = Timer.periodic(const Duration(seconds: 12), (_) {
      if (mounted) ref.invalidate(assessmentsProvider);
    });
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  Future<void> _create() async {
    final assets = await ref.read(assetsProvider.future);
    if (!mounted) return;
    if (assets.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Register and verify an asset first.')));
      return;
    }
    String assetId = assets.first.id;
    String profile = 'passive';
    bool saving = false;
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      backgroundColor: kSurface,
      showDragHandle: true,
      builder: (sheetContext) => StatefulBuilder(
        builder: (context, setState) => Padding(
          padding: EdgeInsets.fromLTRB(20, 0, 20, MediaQuery.of(context).viewInsets.bottom + 24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text('New assessment', style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700)),
              const SizedBox(height: 4),
              const Text('Active engines need an approved authorization. Passive checks still require a verified asset.',
                  style: TextStyle(fontSize: 10.5, color: kMuted, height: 1.5)),
              const SizedBox(height: 16),
              DropdownButtonFormField<String>(
                value: assetId,
                decoration: const InputDecoration(labelText: 'Asset'),
                isExpanded: true,
                items: assets
                    .map((asset) => DropdownMenuItem(
                          value: asset.id,
                          child: Text('${asset.name} (${asset.verification})', overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 12)),
                        ))
                    .toList(),
                onChanged: (value) => setState(() => assetId = value ?? assetId),
              ),
              const SizedBox(height: 10),
              DropdownButtonFormField<String>(
                value: profile,
                decoration: const InputDecoration(labelText: 'Profile'),
                items: const ['passive', 'baseline', 'api_security', 'sast', 'sca', 'mobile_static', 'container']
                    .map((value) => DropdownMenuItem(value: value, child: Text(value.replaceAll('_', ' '), style: const TextStyle(fontSize: 13))))
                    .toList(),
                onChanged: (value) => setState(() => profile = value ?? 'passive'),
              ),
              const SizedBox(height: 16),
              FilledButton(
                onPressed: saving
                    ? null
                    : () async {
                        setState(() => saving = true);
                        try {
                          final result = await ref.read(apiProvider).post('/assessments', data: {
                            'asset_id': assetId,
                            'profile': profile,
                          }) as Map<String, dynamic>;
                          ref.invalidate(assessmentsProvider);
                          ref.invalidate(dashboardProvider);
                          if (sheetContext.mounted) {
                            Navigator.pop(sheetContext);
                            final state = result['state']?.toString() ?? 'queued';
                            ScaffoldMessenger.of(context).showSnackBar(SnackBar(
                              content: Text(state == 'authorization_required'
                                  ? 'Created — approval required before scanning. Approve it in the web console.'
                                  : 'Assessment ${state.replaceAll('_', ' ')}.'),
                            ));
                          }
                        } catch (error) {
                          if (sheetContext.mounted) {
                            ScaffoldMessenger.of(sheetContext).showSnackBar(SnackBar(content: Text(friendlyError(error))));
                            setState(() => saving = false);
                          }
                        }
                      },
                child: saving
                    ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
                    : const Text('Create assessment'),
              ),
            ],
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final assessments = ref.watch(assessmentsProvider);
    return Scaffold(
      backgroundColor: Colors.transparent,
      floatingActionButton: FloatingActionButton.extended(
        onPressed: _create,
        icon: const Icon(Icons.radar, size: 18),
        label: const Text('Scan', style: TextStyle(fontSize: 12)),
        backgroundColor: kPrimary,
        foregroundColor: const Color(0xFF04121F),
      ),
      body: RefreshIndicator(
        onRefresh: () async => ref.invalidate(assessmentsProvider),
        child: assessments.when(
          loading: () => const LoadingView(message: 'Loading assessments'),
          error: (error, _) => ListView(children: [ErrorRetry(error.toString(), onRetry: () => ref.invalidate(assessmentsProvider))]),
          data: (items) {
            if (items.isEmpty) {
              return ListView(children: const [
                SizedBox(height: 60),
                EmptyView(
                  title: 'No assessments',
                  description: 'Create a passive baseline from a verified asset. Results are never simulated.',
                  icon: Icons.radar_outlined,
                ),
              ]);
            }
            return ListView.separated(
              padding: const EdgeInsets.fromLTRB(14, 12, 14, 90),
              itemCount: items.length,
              separatorBuilder: (_, __) => const SizedBox(height: 8),
              itemBuilder: (context, index) {
                final assessment = items[index];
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
                          Expanded(child: Text(assessment.name, maxLines: 1, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600))),
                          StatusChip(assessment.state, color: stateColor(assessment.state)),
                        ],
                      ),
                      const SizedBox(height: 2),
                      Text('${assessment.assetName ?? 'Asset'} · ${assessment.profile.replaceAll('_', ' ')} · ${assessment.engines.join(', ')}',
                          maxLines: 2, style: const TextStyle(fontSize: 9.5, color: kMuted, height: 1.4)),
                      if (assessment.errorMessage != null) ...[
                        const SizedBox(height: 6),
                        Text(assessment.errorMessage!, style: const TextStyle(fontSize: 9.5, color: kMedium, height: 1.4)),
                      ],
                      const SizedBox(height: 10),
                      ClipRRect(
                        borderRadius: BorderRadius.circular(4),
                        child: LinearProgressIndicator(
                          value: assessment.progress / 100,
                          minHeight: 5,
                          backgroundColor: kRaised,
                          valueColor: AlwaysStoppedAnimation(stateColor(assessment.state)),
                        ),
                      ),
                      const SizedBox(height: 6),
                      Row(
                        mainAxisAlignment: MainAxisAlignment.spaceBetween,
                        children: [
                          Text('${assessment.progress}% · ${assessment.finishedAt == null ? 'in progress' : shortDate(assessment.finishedAt)}',
                              style: const TextStyle(fontSize: 8.5, color: kMuted)),
                          Text(assessment.counts.entries.map((entry) => '${entry.value} ${entry.key[0]}').join(' · '),
                              style: const TextStyle(fontSize: 8.5, color: kMuted)),
                        ],
                      ),
                    ],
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
