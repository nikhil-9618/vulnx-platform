import 'package:flutter/material.dart';

import '../core/theme.dart';
import '../widgets/common.dart';

class SplashScreen extends StatelessWidget {
  const SplashScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: Center(
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            const VulnxMark(size: 76),
            const SizedBox(height: 18),
            const Text('VulnX', style: TextStyle(fontSize: 26, fontWeight: FontWeight.w700, letterSpacing: 1)),
            const SizedBox(height: 6),
            const Text('Application security intelligence',
                style: TextStyle(fontSize: 11, color: kMuted, letterSpacing: 1.4)),
            const SizedBox(height: 36),
            const SizedBox(width: 22, height: 22, child: CircularProgressIndicator(strokeWidth: 2)),
            const SizedBox(height: 18),
            const Text('Restoring your session', style: TextStyle(fontSize: 11, color: kMuted)),
          ],
        ),
      ),
    );
  }
}
