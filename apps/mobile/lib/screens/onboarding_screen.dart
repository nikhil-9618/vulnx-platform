import 'package:flutter/material.dart';
import 'package:go_router/go_router.dart';

import '../core/theme.dart';
import '../widgets/common.dart';

class OnboardingScreen extends StatefulWidget {
  const OnboardingScreen({super.key});

  @override
  State<OnboardingScreen> createState() => _OnboardingScreenState();
}

class _OnboardingScreenState extends State<OnboardingScreen> {
  final _controller = PageController();
  int _page = 0;

  static const _pages = [
    (Icons.radar, 'Test what matters', 'Websites, APIs, mobile apps, source code and dependencies — one authorized workflow, with scope recorded before anything runs.'),
    (Icons.bug_report_outlined, 'Understand real risk', 'Findings keep their evidence. Contextual priority explains why an issue matters, without pretending to be an official CVSS score.'),
    (Icons.auto_awesome_outlined, 'Fix faster', 'An evidence-grounded assistant and remediation drafts help developers act. Nothing is merged or deployed automatically.'),
  ];

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: SafeArea(
        child: Padding(
          padding: const EdgeInsets.fromLTRB(22, 12, 22, 24),
          child: Column(
            children: [
              Row(
                children: [
                  const VulnxMark(size: 34),
                  const SizedBox(width: 8),
                  const Text('VulnX', style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600)),
                  const Spacer(),
                  TextButton(onPressed: () => context.go('/login'), child: const Text('Skip')),
                ],
              ),
              Expanded(
                child: PageView.builder(
                  controller: _controller,
                  itemCount: _pages.length,
                  onPageChanged: (index) => setState(() => _page = index),
                  itemBuilder: (context, index) {
                    final page = _pages[index];
                    return Column(
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        Container(
                          padding: const EdgeInsets.all(28),
                          decoration: BoxDecoration(
                            shape: BoxShape.circle,
                            color: kPrimary.withValues(alpha: 0.08),
                            border: Border.all(color: kPrimary.withValues(alpha: 0.25)),
                          ),
                          child: Icon(page.$1, size: 54, color: kPrimary),
                        ),
                        const SizedBox(height: 32),
                        Text(page.$2, textAlign: TextAlign.center, style: const TextStyle(fontSize: 24, fontWeight: FontWeight.w700)),
                        const SizedBox(height: 12),
                        ConstrainedBox(
                          constraints: const BoxConstraints(maxWidth: 330),
                          child: Text(page.$3,
                              textAlign: TextAlign.center,
                              style: const TextStyle(fontSize: 13, color: kMuted, height: 1.65)),
                        ),
                      ],
                    );
                  },
                ),
              ),
              Row(
                mainAxisAlignment: MainAxisAlignment.center,
                children: List.generate(_pages.length, (index) {
                  final active = index == _page;
                  return AnimatedContainer(
                    duration: const Duration(milliseconds: 200),
                    margin: const EdgeInsets.symmetric(horizontal: 3),
                    height: 5,
                    width: active ? 22 : 5,
                    decoration: BoxDecoration(
                      color: active ? kPrimary : kBorder,
                      borderRadius: BorderRadius.circular(8),
                    ),
                  );
                }),
              ),
              const SizedBox(height: 22),
              FilledButton(
                onPressed: () {
                  if (_page == _pages.length - 1) {
                    context.go('/register');
                  } else {
                    _controller.nextPage(duration: const Duration(milliseconds: 260), curve: Curves.easeOut);
                  }
                },
                child: Text(_page == _pages.length - 1 ? 'Create a workspace' : 'Continue'),
              ),
              const SizedBox(height: 8),
              TextButton(
                onPressed: () => context.go('/login'),
                child: const Text('I already have an account'),
              ),
              const SizedBox(height: 8),
              const Text('Only test assets you own or are explicitly authorized to assess.',
                  textAlign: TextAlign.center, style: TextStyle(fontSize: 9, color: kMuted, height: 1.5)),
            ],
          ),
        ),
      ),
    );
  }
}
