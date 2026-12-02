import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'api_client.dart';
import 'models.dart';

final secureStoreProvider = Provider<SecureStore>((ref) => SecureStore());

final apiProvider = Provider<ApiClient>((ref) => ApiClient(ref.watch(secureStoreProvider)));

final dashboardProvider = FutureProvider.autoDispose<Map<String, dynamic>>((ref) async {
  final api = ref.watch(apiProvider);
  final data = await api.get('/analytics/dashboard');
  return data as Map<String, dynamic>;
});

final projectsProvider = FutureProvider.autoDispose<List<Project>>((ref) async {
  final api = ref.watch(apiProvider);
  final data = await api.get('/projects') as List<dynamic>;
  return data.map((row) => Project.fromJson(row as Map<String, dynamic>)).toList();
});

final assetsProvider = FutureProvider.autoDispose<List<Asset>>((ref) async {
  final api = ref.watch(apiProvider);
  final data = await api.get('/assets', query: {'size': 100}) as Map<String, dynamic>;
  return PageResult.fromJson(data, Asset.fromJson).items;
});

final assessmentsProvider = FutureProvider.autoDispose<List<Assessment>>((ref) async {
  final api = ref.watch(apiProvider);
  final data = await api.get('/assessments', query: {'size': 50}) as Map<String, dynamic>;
  return PageResult.fromJson(data, Assessment.fromJson).items;
});

final assessmentProvider = FutureProvider.autoDispose.family<Assessment, String>((ref, id) async {
  final api = ref.watch(apiProvider);
  final data = await api.get('/assessments/$id') as Map<String, dynamic>;
  return Assessment.fromJson(data);
});

final findingsProvider = FutureProvider.autoDispose.family<List<Finding>, String?>((ref, severity) async {
  final api = ref.watch(apiProvider);
  final data = await api.get('/findings', query: {
    'size': 50,
    'sort': 'risk',
    if (severity != null && severity.isNotEmpty) 'severity': severity,
  }) as Map<String, dynamic>;
  return PageResult.fromJson(data, Finding.fromJson).items;
});

final findingProvider = FutureProvider.autoDispose.family<Map<String, dynamic>, String>((ref, id) async {
  final api = ref.watch(apiProvider);
  final finding = await api.get('/findings/$id') as Map<String, dynamic>;
  Map<String, dynamic>? risk;
  try {
    final history = await api.get('/findings/$id/risk') as List<dynamic>;
    if (history.isNotEmpty) risk = history.first as Map<String, dynamic>;
  } catch (_) {
    risk = null;
  }
  return {'finding': finding, 'risk': risk};
});

final findingEvidenceProvider = FutureProvider.autoDispose.family<List<Map<String, dynamic>>, String>((ref, id) async {
  final api = ref.watch(apiProvider);
  final data = await api.get('/findings/$id/evidence') as List<dynamic>;
  return data.map((row) => row as Map<String, dynamic>).toList();
});

final notificationsProvider = FutureProvider.autoDispose<List<AppNotification>>((ref) async {
  final api = ref.watch(apiProvider);
  final data = await api.get('/notifications', query: {'size': 50}) as Map<String, dynamic>;
  return PageResult.fromJson(data, AppNotification.fromJson).items;
});

final unreadProvider = FutureProvider.autoDispose<int>((ref) async {
  final api = ref.watch(apiProvider);
  final data = await api.get('/notifications/unread-count') as Map<String, dynamic>;
  return (data['unread'] as num?)?.toInt() ?? 0;
});

final reportsProvider = FutureProvider.autoDispose<List<ReportItem>>((ref) async {
  final api = ref.watch(apiProvider);
  final data = await api.get('/reports', query: {'size': 50}) as Map<String, dynamic>;
  return PageResult.fromJson(data, ReportItem.fromJson).items;
});

final teamProvider = FutureProvider.autoDispose<List<TeamMember>>((ref) async {
  final api = ref.watch(apiProvider);
  final data = await api.get('/organizations/current/members') as List<dynamic>;
  return data.map((row) => TeamMember.fromJson(row as Map<String, dynamic>)).toList();
});

final sessionsProvider = FutureProvider.autoDispose<List<SessionInfo>>((ref) async {
  final api = ref.watch(apiProvider);
  final data = await api.get('/auth/sessions') as List<dynamic>;
  return data.map((row) => SessionInfo.fromJson(row as Map<String, dynamic>)).toList();
});

final organizationProvider = FutureProvider.autoDispose<Map<String, dynamic>>((ref) async {
  final api = ref.watch(apiProvider);
  final data = await api.get('/organizations/current');
  return data as Map<String, dynamic>;
});
