import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../core/api_client.dart';
import '../core/auth_controller.dart';
import '../core/models.dart';
import '../core/providers.dart';
import '../core/theme.dart';
import '../widgets/common.dart';

class FindingDetailScreen extends ConsumerWidget {
  final String id;
  const FindingDetailScreen({super.key, required this.id});

  Future<void> _triage(BuildContext context, WidgetRef ref, Finding finding) async {
    String status = finding.status;
    final note = TextEditingController();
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
              const Text('Update finding', style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700)),
              const SizedBox(height: 4),
              const Text('Every change is recorded in the append-only triage history.',
                  style: TextStyle(fontSize: 10.5, color: kMuted)),
              const SizedBox(height: 16),
              DropdownButtonFormField<String>(
                value: status,
                decoration: const InputDecoration(labelText: 'Status'),
                items: const ['new', 'under_review', 'confirmed', 'false_positive', 'assigned', 'in_progress', 'fixed', 'retest_required', 'resolved', 'accepted_risk']
                    .map((value) => DropdownMenuItem(value: value, child: Text(value.replaceAll('_', ' '), style: const TextStyle(fontSize: 12))))
                    .toList(),
                onChanged: (value) => setState(() => status = value ?? status),
              ),
              const SizedBox(height: 10),
              TextField(
                controller: note,
                maxLines: 3,
                decoration: const InputDecoration(labelText: 'Note (recommended for false positive or accepted risk)'),
              ),
              const SizedBox(height: 16),
              FilledButton(
                onPressed: saving
                    ? null
                    : () async {
                        setState(() => saving = true);
                        try {
                          await ref.read(apiProvider).patch('/findings/$id', data: {
                            'status': status,
                            if (note.text.trim().isNotEmpty) 'note': note.text.trim(),
                          });
                          ref.invalidate(findingProvider(id));
                          ref.invalidate(findingsProvider);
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
                    : const Text('Save triage'),
              ),
            ],
          ),
        ),
      ),
    );
    note.dispose();
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final result = ref.watch(findingProvider(id));
    final evidence = ref.watch(findingEvidenceProvider(id));
    final auth = ref.watch(authControllerProvider);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Vulnerability'),
        actions: [
          IconButton(
            tooltip: 'Ask the AI assistant',
            onPressed: () => context.push('/assistant?findingId=$id'),
            icon: const Icon(Icons.auto_awesome, size: 19),
          ),
        ],
      ),
      body: result.when(
        loading: () => const LoadingView(message: 'Loading finding'),
        error: (error, _) => ErrorRetry(error.toString(), onRetry: () => ref.invalidate(findingProvider(id))),
        data: (data) {
          final finding = Finding.fromJson(data['finding'] as Map<String, dynamic>);
          final risk = data['risk'] as Map<String, dynamic>?;
          return RefreshIndicator(
            onRefresh: () async {
              ref.invalidate(findingProvider(id));
              ref.invalidate(findingEvidenceProvider(id));
            },
            child: ListView(
              padding: const EdgeInsets.all(14),
              children: [
                Text(finding.title, style: const TextStyle(fontSize: 18, fontWeight: FontWeight.w700, height: 1.35)),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 6,
                  runSpacing: 5,
                  children: [
                    SeverityChip(finding.severity),
                    StatusChip(finding.status.replaceAll('_', ' ')),
                    StatusChip('risk ${finding.riskScore.round()}/100', color: severityColor(finding.riskPriority)),
                    if (finding.cweId != null) StatusChip(finding.cweId!),
                  ],
                ),
                const SizedBox(height: 8),
                Text('${finding.assetName ?? 'Asset'} · ${finding.engine}${finding.location != null ? '\n${finding.location}' : ''}',
                    style: const TextStyle(fontSize: 10, color: kMuted, height: 1.5)),
                const SizedBox(height: 14),
                SectionCard(
                  title: 'What was observed',
                  subtitle: 'Scanner description (secrets redacted)',
                  child: Padding(
                    padding: const EdgeInsets.all(14),
                    child: Text(finding.description, style: const TextStyle(fontSize: 12, color: Color(0xFFCBD5E1), height: 1.65)),
                  ),
                ),
                const SizedBox(height: 12),
                SectionCard(
                  title: 'Contextual risk',
                  subtitle: 'Not an official CVSS score',
                  child: Padding(
                    padding: const EdgeInsets.all(14),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            Container(
                              width: 58,
                              height: 58,
                              alignment: Alignment.center,
                              decoration: BoxDecoration(
                                shape: BoxShape.circle,
                                border: Border.all(color: severityColor(finding.riskPriority).withValues(alpha: 0.6)),
                                color: severityColor(finding.riskPriority).withValues(alpha: 0.08),
                              ),
                              child: Text('${finding.riskScore.round()}', style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700, color: severityColor(finding.riskPriority))),
                            ),
                            const SizedBox(width: 12),
                            Expanded(
                              child: Text(
                                risk?['explanation']?.toString() ??
                                    'Priority considers severity, exposure, asset criticality, data sensitivity and confidence.',
                                style: const TextStyle(fontSize: 11, color: kMuted, height: 1.55),
                              ),
                            ),
                          ],
                        ),
                        if (finding.cvssScore != null) ...[
                          const SizedBox(height: 10),
                          Text('Scanner CVSS base score: ${finding.cvssScore}', style: const TextStyle(fontSize: 10, color: kMuted)),
                        ],
                      ],
                    ),
                  ),
                ),
                const SizedBox(height: 12),
                SectionCard(
                  title: 'Evidence',
                  subtitle: 'Append-only and checksummed server-side',
                  child: evidence.when(
                    loading: () => const LoadingView(message: 'Loading evidence'),
                    error: (error, _) => ErrorRetry(error.toString()),
                    data: (items) {
                      if (items.isEmpty) {
                        return const EmptyView(title: 'No evidence records', description: 'Scanner evidence and analyst notes appear here.', icon: Icons.description_outlined);
                      }
                      return Column(
                        children: items.map((item) {
                          return Padding(
                            padding: const EdgeInsets.fromLTRB(14, 12, 14, 0),
                            child: Container(
                              width: double.infinity,
                              padding: const EdgeInsets.all(10),
                              decoration: BoxDecoration(color: const Color(0xFF050B16), borderRadius: BorderRadius.circular(8), border: Border.all(color: kBorder)),
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Text('${item['kind']}${item['redacted'] == true ? ' · redacted' : ''}',
                                      style: const TextStyle(fontSize: 8.5, color: kMuted, letterSpacing: 0.5)),
                                  const SizedBox(height: 5),
                                  Text(item['content']?.toString() ?? '', style: const TextStyle(fontSize: 9.5, fontFamily: 'monospace', color: Color(0xFFCBD5E1), height: 1.5)),
                                ],
                              ),
                            ),
                          );
                        }).toList(),
                      );
                    },
                  ),
                ),
                if (finding.remediationHint != null) ...[
                  const SizedBox(height: 12),
                  SectionCard(
                    title: 'Remediation hint',
                    subtitle: 'From the scanner',
                    child: Padding(
                      padding: const EdgeInsets.all(14),
                      child: Text(finding.remediationHint!, style: const TextStyle(fontSize: 11.5, color: kMuted, height: 1.6)),
                    ),
                  ),
                ],
                const SizedBox(height: 14),
                if (auth.can('findings:triage'))
                  FilledButton.icon(
                    onPressed: () => _triage(context, ref, finding),
                    icon: const Icon(Icons.edit_outlined, size: 17),
                    label: const Text('Update triage'),
                  ),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  onPressed: () => context.push('/assistant?findingId=$id'),
                  icon: const Icon(Icons.auto_awesome, size: 17),
                  label: const Text('Explain with AI'),
                ),
                const SizedBox(height: 12),
                const Text('A finding reflects the check that produced it; absence of findings is not proof of security.',
                    textAlign: TextAlign.center, style: TextStyle(fontSize: 9, color: kMuted, height: 1.5)),
              ],
            ),
          );
        },
      ),
    );
  }
}
