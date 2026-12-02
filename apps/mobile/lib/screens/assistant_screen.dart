import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../core/api_client.dart';
import '../core/auth_controller.dart';
import '../core/providers.dart';
import '../core/theme.dart';
import '../widgets/common.dart';

class AssistantScreen extends ConsumerStatefulWidget {
  const AssistantScreen({super.key});

  @override
  ConsumerState<AssistantScreen> createState() => _AssistantScreenState();
}

class _AssistantScreenState extends ConsumerState<AssistantScreen> {
  final _question = TextEditingController();
  final List<Map<String, dynamic>> _messages = [];
  bool _busy = false;
  String? _findingId;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _findingId ??= GoRouterState.of(context).uri.queryParameters['findingId'];
  }

  @override
  void dispose() {
    _question.dispose();
    super.dispose();
  }

  Future<void> _send([String? preset]) async {
    final text = (preset ?? _question.text).trim();
    if (text.isEmpty || _busy) return;
    setState(() {
      _messages.add({'role': 'user', 'text': text});
      _busy = true;
    });
    _question.clear();
    try {
      final answer = await ref.read(apiProvider).post('/ai/assistant', data: {
        'question': text,
        if (_findingId != null) 'finding_id': _findingId,
      }) as Map<String, dynamic>;
      if (mounted) setState(() => _messages.add({'role': 'assistant', 'answer': answer}));
    } catch (error) {
      if (mounted) setState(() => _messages.add({'role': 'error', 'text': friendlyError(error)}));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final auth = ref.watch(authControllerProvider);
    if (!auth.can('ai:use')) {
      return const EmptyView(title: 'AI assistant unavailable', description: 'Your role does not include AI access.', icon: Icons.lock_outline);
    }
    return Column(
      children: [
        if (_findingId != null)
          Container(
            margin: const EdgeInsets.fromLTRB(14, 10, 14, 0),
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 7),
            decoration: BoxDecoration(color: kPrimary.withValues(alpha: 0.08), borderRadius: BorderRadius.circular(8), border: Border.all(color: kPrimary.withValues(alpha: 0.25))),
            child: Row(
              children: [
                const Icon(Icons.link, size: 13, color: kPrimary),
                const SizedBox(width: 6),
                const Expanded(child: Text('Context: a specific finding', style: TextStyle(fontSize: 10, color: kPrimary))),
                GestureDetector(
                  onTap: () => setState(() => _findingId = null),
                  child: const Icon(Icons.close, size: 13, color: kPrimary),
                ),
              ],
            ),
          ),
        Expanded(
          child: _messages.isEmpty
              ? ListView(
                  padding: const EdgeInsets.all(18),
                  children: [
                    const SizedBox(height: 20),
                    const Icon(Icons.auto_awesome, size: 34, color: kPrimary),
                    const SizedBox(height: 10),
                    const Text('Grounded in your findings', textAlign: TextAlign.center, style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600)),
                    const SizedBox(height: 4),
                    const Text('Answers reference stored evidence. The assistant cannot run commands or invent scan results.',
                        textAlign: TextAlign.center, style: TextStyle(fontSize: 10.5, color: kMuted, height: 1.6)),
                    const SizedBox(height: 18),
                    for (final prompt in [
                      'Summarize my security posture and the most important gaps.',
                      'Which issues should be fixed first, and why?',
                      'Explain my highest-risk vulnerability in plain language.',
                      'What evidence supports the latest critical finding?',
                    ])
                      Padding(
                        padding: const EdgeInsets.only(bottom: 7),
                        child: OutlinedButton(
                          onPressed: () => _send(prompt),
                          child: Text(prompt, textAlign: TextAlign.left, style: const TextStyle(fontSize: 10.5)),
                        ),
                      ),
                  ],
                )
              : ListView.builder(
                  padding: const EdgeInsets.all(14),
                  itemCount: _messages.length + (_busy ? 1 : 0),
                  itemBuilder: (context, index) {
                    if (index >= _messages.length) {
                      return const Padding(
                        padding: EdgeInsets.all(12),
                        child: Row(children: [
                          SizedBox(width: 14, height: 14, child: CircularProgressIndicator(strokeWidth: 2)),
                          SizedBox(width: 8),
                          Text('Grounding answer in evidence…', style: TextStyle(fontSize: 10, color: kMuted)),
                        ]),
                      );
                    }
                    final message = _messages[index];
                    final isUser = message['role'] == 'user';
                    final isError = message['role'] == 'error';
                    return Align(
                      alignment: isUser ? Alignment.centerRight : Alignment.centerLeft,
                      child: Container(
                        margin: const EdgeInsets.only(bottom: 8),
                        constraints: const BoxConstraints(maxWidth: 340),
                        padding: const EdgeInsets.all(11),
                        decoration: BoxDecoration(
                          color: isUser ? kPrimary.withValues(alpha: 0.12) : isError ? kCritical.withValues(alpha: 0.08) : kSurface,
                          borderRadius: BorderRadius.circular(10),
                          border: Border.all(color: isUser ? kPrimary.withValues(alpha: 0.3) : isError ? kCritical.withValues(alpha: 0.3) : kBorder),
                        ),
                        child: isUser
                            ? Text(message['text'].toString(), style: const TextStyle(fontSize: 11.5, height: 1.55))
                            : isError
                                ? Text(message['text'].toString(), style: const TextStyle(fontSize: 11, color: kCritical, height: 1.5))
                                : _answer(message['answer'] as Map<String, dynamic>),
                      ),
                    );
                  },
                ),
        ),
        Container(
          padding: EdgeInsets.fromLTRB(12, 8, 12, MediaQuery.of(context).viewInsets.bottom + 10),
          decoration: const BoxDecoration(color: Color(0xFF070E1B), border: Border(top: BorderSide(color: kBorder))),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.end,
            children: [
              Expanded(
                child: TextField(
                  controller: _question,
                  minLines: 1,
                  maxLines: 4,
                  textInputAction: TextInputAction.newline,
                  decoration: const InputDecoration(hintText: 'Ask about a finding or your posture…', isDense: true),
                ),
              ),
              const SizedBox(width: 8),
              IconButton.filled(
                onPressed: _busy ? null : _send,
                icon: const Icon(Icons.arrow_upward, size: 18),
              ),
            ],
          ),
        ),
      ],
    );
  }

  Widget _answer(Map<String, dynamic> answer) {
    final refs = (answer['evidence_refs'] as List<dynamic>? ?? []).map((row) => row.toString()).toList();
    final actions = (answer['suggested_actions'] as List<dynamic>? ?? []).map((row) => row.toString()).toList();
    final confidence = ((answer['confidence'] as num?)?.toDouble() ?? 0) * 100;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(answer['answer']?.toString() ?? '', style: const TextStyle(fontSize: 11.5, height: 1.6)),
        if (refs.isNotEmpty) ...[
          const SizedBox(height: 8),
          const Text('EVIDENCE REFERENCES', style: TextStyle(fontSize: 8, color: kMuted, letterSpacing: 0.5)),
          const SizedBox(height: 3),
          Wrap(
            spacing: 4,
            runSpacing: 3,
            children: refs.map((ref) => Container(
              padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 2),
              decoration: BoxDecoration(border: Border.all(color: kBorder), borderRadius: BorderRadius.circular(4)),
              child: Text(ref, style: const TextStyle(fontSize: 8, fontFamily: 'monospace', color: kMuted)),
            )).toList(),
          ),
        ],
        if (actions.isNotEmpty) ...[
          const SizedBox(height: 8),
          for (final action in actions)
            Padding(
              padding: const EdgeInsets.only(bottom: 2),
              child: Text('• $action', style: const TextStyle(fontSize: 10, color: kMuted, height: 1.5)),
            ),
        ],
        const SizedBox(height: 8),
        Text('Confidence ${confidence.toStringAsFixed(0)}% · ${answer['provider']}${answer['fallback'] == true ? ' · fallback' : ''}',
            style: const TextStyle(fontSize: 8, color: kMuted)),
        if (answer['uncertainty'] != null)
          Text(answer['uncertainty'].toString(), style: const TextStyle(fontSize: 8.5, color: kMedium)),
      ],
    );
  }
}
