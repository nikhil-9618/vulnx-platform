import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:open_filex/open_filex.dart';

import '../core/api_client.dart';
import '../core/models.dart';
import '../core/providers.dart';
import '../core/theme.dart';
import '../widgets/common.dart';

class ReportsScreen extends ConsumerWidget {
  const ReportsScreen({super.key});

  Future<void> _generate(BuildContext context, WidgetRef ref) async {
    final List<Assessment> assessments;
    try {
      assessments = await ref.read(assessmentsProvider.future);
    } catch (error) {
      if (context.mounted) showApiError(context, friendlyError(error));
      return;
    }
    if (!context.mounted) return;
    final completed = assessments.where((item) => item.state == 'completed').toList();
    if (completed.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('No completed assessments to report on.')));
      return;
    }
    String assessmentId = completed.first.id;
    String format = 'pdf';
    bool saving = false;
    await showModalBottomSheet<void>(
      context: context,
      backgroundColor: kSurface,
      showDragHandle: true,
      builder: (sheetContext) => StatefulBuilder(
        builder: (context, setState) => Padding(
          padding: const EdgeInsets.fromLTRB(20, 0, 20, 24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text('Generate report', style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700)),
              const SizedBox(height: 12),
              DropdownButtonFormField<String>(
                value: assessmentId,
                isExpanded: true,
                decoration: const InputDecoration(labelText: 'Completed assessment'),
                items: completed
                    .map((assessment) => DropdownMenuItem(
                          value: assessment.id,
                          child: Text(assessment.name, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 12)),
                        ))
                    .toList(),
                onChanged: (value) => setState(() => assessmentId = value ?? assessmentId),
              ),
              const SizedBox(height: 10),
              DropdownButtonFormField<String>(
                value: format,
                decoration: const InputDecoration(labelText: 'Format'),
                items: const ['pdf', 'csv', 'json']
                    .map((value) => DropdownMenuItem(value: value, child: Text(value.toUpperCase(), style: const TextStyle(fontSize: 13))))
                    .toList(),
                onChanged: (value) => setState(() => format = value ?? 'pdf'),
              ),
              const SizedBox(height: 16),
              FilledButton(
                onPressed: saving
                    ? null
                    : () async {
                        setState(() => saving = true);
                        try {
                          await ref.read(apiProvider).post('/reports', data: {'assessment_id': assessmentId, 'format': format});
                          ref.invalidate(reportsProvider);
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
                    : const Text('Generate'),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Future<void> _download(BuildContext context, WidgetRef ref, ReportItem report) async {
    final messenger = ScaffoldMessenger.of(context);
    try {
      final path = await ref.read(apiProvider).downloadReport(report.id, report.filename);
      await OpenFilex.open(path);
    } catch (error) {
      messenger.showSnackBar(SnackBar(content: Text(friendlyError(error))));
    }
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final reports = ref.watch(reportsProvider);
    return Scaffold(
      backgroundColor: Colors.transparent,
      floatingActionButton: FloatingActionButton.extended(
        onPressed: () => _generate(context, ref),
        icon: const Icon(Icons.description_outlined, size: 18),
        label: const Text('Report', style: TextStyle(fontSize: 12)),
        backgroundColor: kPrimary,
        foregroundColor: const Color(0xFF04121F),
      ),
      body: RefreshIndicator(
        onRefresh: () async => ref.invalidate(reportsProvider),
        child: reports.when(
          loading: () => const LoadingView(message: 'Loading reports'),
          error: (error, _) => ListView(children: [ErrorRetry(error.toString(), onRetry: () => ref.invalidate(reportsProvider))]),
          data: (items) {
            if (items.isEmpty) {
              return ListView(children: const [
                SizedBox(height: 60),
                EmptyView(
                  title: 'No reports yet',
                  description: 'Generate a PDF, CSV or JSON report from any completed assessment.',
                  icon: Icons.description_outlined,
                ),
              ]);
            }
            return ListView.separated(
              padding: const EdgeInsets.fromLTRB(14, 12, 14, 90),
              itemCount: items.length,
              separatorBuilder: (_, __) => const SizedBox(height: 8),
              itemBuilder: (context, index) {
                final report = items[index];
                return ListTile(
                  tileColor: kSurface,
                  shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10), side: const BorderSide(color: kBorder, width: 0.6)),
                  leading: const Icon(Icons.insert_drive_file_outlined, color: kPrimary, size: 22),
                  title: Text(report.filename, maxLines: 1, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 12)),
                  subtitle: Text('${report.format.toUpperCase()} · ${(report.sizeBytes / 1024).toStringAsFixed(1)} KB · ${report.state}',
                      style: const TextStyle(fontSize: 9, color: kMuted)),
                  trailing: IconButton(
                    tooltip: 'Download and open',
                    onPressed: report.state == 'ready' ? () => _download(context, ref, report) : null,
                    icon: const Icon(Icons.download_outlined, size: 19),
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
