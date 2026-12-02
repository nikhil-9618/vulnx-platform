class User {
  final String id;
  final String email;
  final String fullName;
  final String? jobTitle;
  final bool emailVerified;
  final bool platformAdmin;
  final bool mfaEnabled;

  const User({
    required this.id,
    required this.email,
    required this.fullName,
    required this.emailVerified,
    required this.platformAdmin,
    required this.mfaEnabled,
    this.jobTitle,
  });

  factory User.fromJson(Map<String, dynamic> json) => User(
        id: json['id'] as String,
        email: json['email'] as String,
        fullName: json['full_name'] as String? ?? '',
        jobTitle: json['job_title'] as String?,
        emailVerified: json['is_email_verified'] == true,
        platformAdmin: json['is_platform_admin'] == true,
        mfaEnabled: json['mfa_enabled'] == true,
      );
}

class Membership {
  final String organizationId;
  final String organizationName;
  final String role;
  final String planCode;

  const Membership({
    required this.organizationId,
    required this.organizationName,
    required this.role,
    required this.planCode,
  });

  factory Membership.fromJson(Map<String, dynamic> json) => Membership(
        organizationId: json['organization_id'] as String,
        organizationName: json['organization_name'] as String? ?? '',
        role: json['role'] as String? ?? '',
        planCode: json['plan_code'] as String? ?? '',
      );
}

class Session {
  final User user;
  final List<Membership> memberships;
  final List<String> permissions;

  const Session({required this.user, required this.memberships, required this.permissions});

  factory Session.fromJson(Map<String, dynamic> json) => Session(
        user: User.fromJson(json['user'] as Map<String, dynamic>),
        memberships: (json['memberships'] as List<dynamic>? ?? [])
            .map((row) => Membership.fromJson(row as Map<String, dynamic>))
            .toList(),
        permissions: (json['permissions'] as List<dynamic>? ?? []).map((row) => row.toString()).toList(),
      );

  bool can(String permission) => permissions.contains(permission);
}

class Project {
  final String id;
  final String name;
  final String key;
  final String? description;
  final int assets;
  final int assessments;
  final int openFindings;
  final int critical;

  const Project({
    required this.id,
    required this.name,
    required this.key,
    required this.assets,
    required this.assessments,
    required this.openFindings,
    required this.critical,
    this.description,
  });

  factory Project.fromJson(Map<String, dynamic> json) => Project(
        id: json['id'] as String,
        name: json['name'] as String? ?? '',
        key: json['key'] as String? ?? '',
        description: json['description'] as String?,
        assets: (json['asset_count'] as num?)?.toInt() ?? 0,
        assessments: (json['assessment_count'] as num?)?.toInt() ?? 0,
        openFindings: (json['open_findings'] as num?)?.toInt() ?? 0,
        critical: (json['critical_findings'] as num?)?.toInt() ?? 0,
      );
}

class Asset {
  final String id;
  final String name;
  final String type;
  final String identifier;
  final String environment;
  final String criticality;
  final String verification;
  final int openFindings;
  final int critical;
  final int assessments;

  const Asset({
    required this.id,
    required this.name,
    required this.type,
    required this.identifier,
    required this.environment,
    required this.criticality,
    required this.verification,
    required this.openFindings,
    required this.critical,
    required this.assessments,
  });

  factory Asset.fromJson(Map<String, dynamic> json) => Asset(
        id: json['id'] as String,
        name: json['name'] as String? ?? '',
        type: json['type'] as String? ?? '',
        identifier: json['identifier'] as String? ?? '',
        environment: json['environment'] as String? ?? '',
        criticality: json['criticality'] as String? ?? '',
        verification: json['verification_status'] as String? ?? '',
        openFindings: (json['open_findings'] as num?)?.toInt() ?? 0,
        critical: (json['critical_findings'] as num?)?.toInt() ?? 0,
        assessments: (json['assessment_count'] as num?)?.toInt() ?? 0,
      );
}

class Assessment {
  final String id;
  final String name;
  final String assetId;
  final String? assetName;
  final String profile;
  final String state;
  final int progress;
  final List<String> engines;
  final Map<String, dynamic> counts;
  final String? errorMessage;
  final String? finishedAt;

  const Assessment({
    required this.id,
    required this.name,
    required this.assetId,
    required this.profile,
    required this.state,
    required this.progress,
    required this.engines,
    required this.counts,
    this.assetName,
    this.errorMessage,
    this.finishedAt,
  });

  factory Assessment.fromJson(Map<String, dynamic> json) => Assessment(
        id: json['id'] as String,
        name: json['name'] as String? ?? '',
        assetId: json['asset_id'] as String? ?? '',
        assetName: json['asset_name'] as String?,
        profile: json['profile'] as String? ?? '',
        state: json['state'] as String? ?? '',
        progress: (json['progress'] as num?)?.toInt() ?? 0,
        engines: (json['engines'] as List<dynamic>? ?? []).map((row) => row.toString()).toList(),
        counts: (json['finding_counts'] as Map<String, dynamic>?) ?? const {},
        errorMessage: json['error_message'] as String?,
        finishedAt: json['finished_at'] as String?,
      );

  bool get active => const {'running', 'queued', 'pending'}.contains(state);
}

class Finding {
  final String id;
  final String title;
  final String description;
  final String severity;
  final String status;
  final String engine;
  final String? assetName;
  final String assetId;
  final String? location;
  final String? cweId;
  final double riskScore;
  final String riskPriority;
  final String? evidenceSummary;
  final String? remediationHint;
  final double? cvssScore;
  final int evidenceCount;
  final String createdAt;

  const Finding({
    required this.id,
    required this.title,
    required this.description,
    required this.severity,
    required this.status,
    required this.engine,
    required this.assetId,
    required this.riskScore,
    required this.riskPriority,
    required this.evidenceCount,
    required this.createdAt,
    this.assetName,
    this.location,
    this.cweId,
    this.evidenceSummary,
    this.remediationHint,
    this.cvssScore,
  });

  factory Finding.fromJson(Map<String, dynamic> json) => Finding(
        id: json['id'] as String,
        title: json['title'] as String? ?? '',
        description: json['description'] as String? ?? '',
        severity: json['severity'] as String? ?? 'info',
        status: json['status'] as String? ?? 'new',
        engine: json['engine'] as String? ?? '',
        assetId: json['asset_id'] as String? ?? '',
        assetName: json['asset_name'] as String?,
        location: json['location'] as String?,
        cweId: json['cwe_id'] as String?,
        riskScore: (json['risk_score'] as num?)?.toDouble() ?? 0,
        riskPriority: json['risk_priority'] as String? ?? 'low',
        evidenceSummary: json['evidence_summary'] as String?,
        remediationHint: json['remediation_hint'] as String?,
        cvssScore: (json['cvss_score'] as num?)?.toDouble(),
        evidenceCount: (json['evidence_count'] as num?)?.toInt() ?? 0,
        createdAt: json['created_at'] as String? ?? '',
      );
}

class AppNotification {
  final String id;
  final String title;
  final String body;
  final String type;
  final String severity;
  final String? link;
  final String? readAt;
  final String createdAt;

  const AppNotification({
    required this.id,
    required this.title,
    required this.body,
    required this.type,
    required this.severity,
    required this.createdAt,
    this.link,
    this.readAt,
  });

  factory AppNotification.fromJson(Map<String, dynamic> json) => AppNotification(
        id: json['id'] as String,
        title: json['title'] as String? ?? '',
        body: json['body'] as String? ?? '',
        type: json['type'] as String? ?? '',
        severity: json['severity'] as String? ?? 'info',
        link: json['link'] as String?,
        readAt: json['read_at'] as String?,
        createdAt: json['created_at'] as String? ?? '',
      );

  bool get unread => readAt == null;
}

class ReportItem {
  final String id;
  final String filename;
  final String format;
  final String state;
  final int sizeBytes;
  final String createdAt;

  const ReportItem({
    required this.id,
    required this.filename,
    required this.format,
    required this.state,
    required this.sizeBytes,
    required this.createdAt,
  });

  factory ReportItem.fromJson(Map<String, dynamic> json) => ReportItem(
        id: json['id'] as String,
        filename: json['filename'] as String? ?? '',
        format: json['format'] as String? ?? 'pdf',
        state: json['state'] as String? ?? '',
        sizeBytes: (json['size_bytes'] as num?)?.toInt() ?? 0,
        createdAt: json['created_at'] as String? ?? '',
      );
}

class TeamMember {
  final String id;
  final String fullName;
  final String email;
  final String role;

  const TeamMember({required this.id, required this.fullName, required this.email, required this.role});

  factory TeamMember.fromJson(Map<String, dynamic> json) => TeamMember(
        id: json['id'] as String,
        fullName: json['full_name'] as String? ?? '',
        email: json['email'] as String? ?? '',
        role: json['role'] as String? ?? '',
      );
}

class SessionInfo {
  final String id;
  final String? userAgent;
  final String? ipAddress;
  final bool current;
  final String createdAt;

  const SessionInfo({required this.id, required this.current, required this.createdAt, this.userAgent, this.ipAddress});

  factory SessionInfo.fromJson(Map<String, dynamic> json) => SessionInfo(
        id: json['id'] as String,
        userAgent: json['user_agent'] as String?,
        ipAddress: json['ip_address'] as String?,
        current: json['current'] == true,
        createdAt: json['created_at'] as String? ?? '',
      );
}

class PageResult<T> {
  final List<T> items;
  final int total;

  const PageResult({required this.items, required this.total});

  factory PageResult.fromJson(Map<String, dynamic> json, T Function(Map<String, dynamic>) parse) => PageResult(
        items: (json['items'] as List<dynamic>? ?? []).map((row) => parse(row as Map<String, dynamic>)).toList(),
        total: (json['total'] as num?)?.toInt() ?? 0,
      );
}
