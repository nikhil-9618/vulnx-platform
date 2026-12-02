import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import 'core/auth_controller.dart';
import 'core/providers.dart';
import 'core/theme.dart';
import 'screens/assets_screen.dart';
import 'screens/assessments_screen.dart';
import 'screens/assistant_screen.dart';
import 'screens/dashboard_screen.dart';
import 'screens/finding_detail_screen.dart';
import 'screens/findings_screen.dart';
import 'screens/login_screen.dart';
import 'screens/mfa_screen.dart';
import 'screens/notifications_screen.dart';
import 'screens/onboarding_screen.dart';
import 'screens/organization_screen.dart';
import 'screens/profile_screen.dart';
import 'screens/projects_screen.dart';
import 'screens/register_screen.dart';
import 'screens/reports_screen.dart';
import 'screens/security_screen.dart';
import 'screens/splash_screen.dart';
import 'screens/team_screen.dart';

final routerProvider = Provider<GoRouter>((ref) {
  final auth = ref.watch(authControllerProvider);
  return GoRouter(
    initialLocation: '/splash',
    redirect: (context, state) {
      final location = state.uri.path;
      final onSplash = location == '/splash';
      final onAuth = const {'/onboarding', '/login', '/register'}.contains(location);
      if (auth.status == AuthStatus.booting) return onSplash ? null : '/splash';
      if (auth.status == AuthStatus.mfaRequired) return location == '/mfa' ? null : '/mfa';
      if (auth.status == AuthStatus.unauthenticated) {
        if (onAuth || location == '/mfa') return null;
        return '/onboarding';
      }
      if (onAuth || onSplash || location == '/mfa') return '/dashboard';
      return null;
    },
    routes: [
      GoRoute(path: '/splash', builder: (_, __) => const SplashScreen()),
      GoRoute(path: '/onboarding', builder: (_, __) => const OnboardingScreen()),
      GoRoute(path: '/login', builder: (_, __) => const LoginScreen()),
      GoRoute(path: '/register', builder: (_, __) => const RegisterScreen()),
      GoRoute(path: '/mfa', builder: (_, __) => const MfaScreen()),
      GoRoute(path: '/finding/:id', builder: (_, state) => FindingDetailScreen(id: state.pathParameters['id']!)),
      ShellRoute(
        builder: (context, state, child) => AppShell(location: state.uri.path, child: child),
        routes: [
          GoRoute(path: '/dashboard', builder: (_, __) => const DashboardScreen()),
          GoRoute(path: '/assets', builder: (_, __) => const AssetsScreen()),
          GoRoute(path: '/assessments', builder: (_, __) => const AssessmentsScreen()),
          GoRoute(path: '/vulnerabilities', builder: (_, __) => const FindingsScreen()),
          GoRoute(path: '/projects', builder: (_, __) => const ProjectsScreen()),
          GoRoute(path: '/assistant', builder: (_, __) => const AssistantScreen()),
          GoRoute(path: '/reports', builder: (_, __) => const ReportsScreen()),
          GoRoute(path: '/notifications', builder: (_, __) => const NotificationsScreen()),
          GoRoute(path: '/team', builder: (_, __) => const TeamScreen()),
          GoRoute(path: '/profile', builder: (_, __) => const ProfileScreen()),
          GoRoute(path: '/security', builder: (_, __) => const SecurityScreen()),
          GoRoute(path: '/organizations', builder: (_, __) => const OrganizationScreen()),
        ],
      ),
    ],
  );
});

class VulnxApp extends ConsumerWidget {
  const VulnxApp({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final router = ref.watch(routerProvider);
    return MaterialApp.router(
      title: 'VulnX',
      debugShowCheckedModeBanner: false,
      theme: buildTheme(),
      routerConfig: router,
    );
  }
}

const _titles = {
  '/dashboard': 'Security posture',
  '/assets': 'Assets',
  '/assessments': 'Assessments',
  '/vulnerabilities': 'Vulnerabilities',
  '/projects': 'Projects',
  '/assistant': 'AI assistant',
  '/reports': 'Reports',
  '/notifications': 'Notifications',
  '/team': 'Team',
  '/profile': 'Profile',
  '/security': 'Security settings',
  '/organizations': 'Organizations',
};

class AppShell extends ConsumerWidget {
  final String location;
  final Widget child;
  const AppShell({super.key, required this.location, required this.child});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final auth = ref.watch(authControllerProvider);
    final unread = ref.watch(unreadProvider).valueOrNull ?? 0;
    final membership = auth.membership;
    final index = const ['/dashboard', '/assets', '/assessments', '/vulnerabilities']
        .indexWhere((path) => location.startsWith(path));
    return Scaffold(
      appBar: AppBar(
        title: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(_titles[location] ?? 'VulnX', style: const TextStyle(fontSize: 17, fontWeight: FontWeight.w600)),
            if (membership != null)
              GestureDetector(
                onTap: () => context.push('/organizations'),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Text(membership.organizationName,
                        style: const TextStyle(fontSize: 10, color: kMuted, fontWeight: FontWeight.w400)),
                    const Icon(Icons.keyboard_arrow_down, size: 13, color: kMuted),
                  ],
                ),
              ),
          ],
        ),
        actions: [
          IconButton(
            tooltip: 'Notifications',
            onPressed: () => context.push('/notifications'),
            icon: Badge(
              isLabelVisible: unread > 0,
              label: Text('$unread', style: const TextStyle(fontSize: 9)),
              child: const Icon(Icons.notifications_none, size: 21),
            ),
          ),
          IconButton(
            tooltip: 'More',
            onPressed: () => _openMore(context),
            icon: const Icon(Icons.grid_view_rounded, size: 20),
          ),
          const SizedBox(width: 4),
        ],
      ),
      body: SafeArea(child: child),
      bottomNavigationBar: NavigationBar(
        selectedIndex: index < 0 ? 0 : index,
        onDestinationSelected: (value) {
          final paths = ['/dashboard', '/assets', '/assessments', '/vulnerabilities'];
          context.go(paths[value]);
        },
        destinations: const [
          NavigationDestination(icon: Icon(Icons.speed_outlined), selectedIcon: Icon(Icons.speed), label: 'Posture'),
          NavigationDestination(icon: Icon(Icons.dns_outlined), selectedIcon: Icon(Icons.dns), label: 'Assets'),
          NavigationDestination(icon: Icon(Icons.radar_outlined), selectedIcon: Icon(Icons.radar), label: 'Scans'),
          NavigationDestination(icon: Icon(Icons.bug_report_outlined), selectedIcon: Icon(Icons.bug_report), label: 'Findings'),
        ],
      ),
    );
  }

  void _openMore(BuildContext context) {
    showModalBottomSheet<void>(
      context: context,
      backgroundColor: kSurface,
      showDragHandle: true,
      builder: (sheetContext) => SafeArea(
        child: Padding(
          padding: const EdgeInsets.fromLTRB(12, 0, 12, 16),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              _moreTile(sheetContext, Icons.folder_outlined, 'Projects', '/projects'),
              _moreTile(sheetContext, Icons.auto_awesome_outlined, 'AI assistant', '/assistant'),
              _moreTile(sheetContext, Icons.description_outlined, 'Reports', '/reports'),
              _moreTile(sheetContext, Icons.groups_outlined, 'Team', '/team'),
              _moreTile(sheetContext, Icons.business_outlined, 'Organizations', '/organizations'),
              _moreTile(sheetContext, Icons.person_outline, 'Profile', '/profile'),
              _moreTile(sheetContext, Icons.shield_outlined, 'Security settings', '/security'),
            ],
          ),
        ),
      ),
    );
  }

  Widget _moreTile(BuildContext context, IconData icon, String label, String path) {
    return ListTile(
      dense: true,
      leading: Icon(icon, size: 20, color: kPrimary),
      title: Text(label, style: const TextStyle(fontSize: 13)),
      trailing: const Icon(Icons.chevron_right, size: 18, color: kMuted),
      onTap: () {
        Navigator.of(context).pop();
        context.push(path);
      },
    );
  }
}
