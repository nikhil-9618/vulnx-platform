import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../core/api_client.dart';
import '../core/providers.dart';
import '../core/theme.dart';
import '../widgets/common.dart';

class AssetsScreen extends ConsumerWidget {
  const AssetsScreen({super.key});

  Future<void> _register(BuildContext context, WidgetRef ref) async {
    final name = TextEditingController();
    final identifier = TextEditingController();
    String type = 'website';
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
              const Text('Register an asset', style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700)),
              const SizedBox(height: 4),
              const Text('Only register assets your organization owns or is authorized to test.',
                  style: TextStyle(fontSize: 10.5, color: kMuted, height: 1.5)),
              const SizedBox(height: 16),
              TextField(controller: name, decoration: const InputDecoration(labelText: 'Name', hintText: 'Customer portal')),
              const SizedBox(height: 10),
              DropdownButtonFormField<String>(
                value: type,
                decoration: const InputDecoration(labelText: 'Type'),
                items: const ['website', 'api', 'domain', 'repository', 'android', 'ios', 'container']
                    .map((value) => DropdownMenuItem(value: value, child: Text(value, style: const TextStyle(fontSize: 13))))
                    .toList(),
                onChanged: (value) => setState(() => type = value ?? 'website'),
              ),
              const SizedBox(height: 10),
              TextField(
                controller: identifier,
                keyboardType: TextInputType.url,
                autocorrect: false,
                decoration: const InputDecoration(labelText: 'Identifier', hintText: 'https://app.example.com'),
              ),
              const SizedBox(height: 16),
              FilledButton(
                onPressed: saving
                    ? null
                    : () async {
                        if (name.text.trim().length < 2 || identifier.text.trim().length < 3) return;
                        setState(() => saving = true);
                        try {
                          await ref.read(apiProvider).post('/assets', data: {
                            'name': name.text.trim(),
                            'type': type,
                            'identifier': identifier.text.trim(),
                          });
                          ref.invalidate(assetsProvider);
                          ref.invalidate(dashboardProvider);
                          if (sheetContext.mounted) Navigator.pop(sheetContext);
                        } catch (error) {
                          if (sheetContext.mounted) {
                            ScaffoldMessenger.of(sheetContext).showSnackBar(SnackBar(content: Text(friendlyError(error))));
                            setState(() => saving = false);
                          }
                        }
                      },
                child: saving
                    ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
                    : const Text('Register asset'),
              ),
            ],
          ),
        ),
      ),
    );
    name.dispose();
    identifier.dispose();
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final assets = ref.watch(assetsProvider);
    return Scaffold(
      backgroundColor: Colors.transparent,
      floatingActionButton: FloatingActionButton.extended(
        onPressed: () => _register(context, ref),
        icon: const Icon(Icons.add, size: 18),
        label: const Text('Asset', style: TextStyle(fontSize: 12)),
        backgroundColor: kPrimary,
        foregroundColor: const Color(0xFF04121F),
      ),
      body: RefreshIndicator(
        onRefresh: () async => ref.invalidate(assetsProvider),
        child: assets.when(
          loading: () => const LoadingView(message: 'Loading assets'),
          error: (error, _) => ListView(children: [ErrorRetry(error.toString(), onRetry: () => ref.invalidate(assetsProvider))]),
          data: (items) {
            if (items.isEmpty) {
              return ListView(children: const [
                SizedBox(height: 60),
                EmptyView(
                  title: 'No assets yet',
                  description: 'Register a website, API, repository, mobile package or container image to begin.',
                  icon: Icons.dns_outlined,
                ),
              ]);
            }
            return ListView.separated(
              padding: const EdgeInsets.fromLTRB(14, 12, 14, 90),
              itemCount: items.length,
              separatorBuilder: (_, __) => const SizedBox(height: 8),
              itemBuilder: (context, index) {
                final asset = items[index];
                final verified = asset.verification == 'verified';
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
                          Expanded(child: Text(asset.name, style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600))),
                          StatusChip(asset.verification, color: verified ? kSuccess : kMedium),
                        ],
                      ),
                      const SizedBox(height: 2),
                      Text(asset.identifier, maxLines: 1, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 9.5, color: kMuted, fontFamily: 'monospace')),
                      const SizedBox(height: 10),
                      Wrap(
                        spacing: 6,
                        runSpacing: 4,
                        children: [
                          StatusChip(asset.type),
                          StatusChip(asset.environment),
                          StatusChip('${asset.criticality} criticality', color: severityColor(asset.criticality)),
                          if (asset.critical > 0) StatusChip('${asset.critical} critical', color: kCritical),
                          if (asset.openFindings > 0) StatusChip('${asset.openFindings} open', color: kHigh),
                          StatusChip('${asset.assessments} scans'),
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
