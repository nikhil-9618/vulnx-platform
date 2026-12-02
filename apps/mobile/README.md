# VulnX mobile

Flutter management client for Android and iOS. It talks to the same `/api/v1` backend as
the web app and is intentionally a **management client**: it can monitor assessments,
triage findings, read reports and switch organizations, but it never runs scans.

## Stack

- Flutter / Dart, Material 3 dark theme
- Riverpod state management
- GoRouter navigation
- Dio HTTP with bearer access tokens and rotating refresh tokens
- `flutter_secure_storage` for tokens and organization selection
- `local_auth` biometric unlock (when supported and enabled)
- 18 screens: splash, onboarding, login, register, MFA, dashboard, organization selector,
  projects, assets, assessments, vulnerability list, vulnerability detail, AI assistant,
  reports, notifications, team, profile, security settings

## Run

```bash
flutter pub get
flutter run --dart-define=API_BASE_URL=http://10.0.2.2:8000/api/v1   # Android emulator
flutter run --dart-define=API_BASE_URL=http://127.0.0.1:8000/api/v1  # iOS simulator
```

Use an HTTPS host for physical devices. The API must be reachable from the device; do not
use `localhost` for a physical phone.

## Security behaviour

- Access and refresh tokens are stored in the platform keystore/keychain, never
  `SharedPreferences`.
- The API client retries once after a refresh, and clears the session if refresh fails.
- Organization selection is sent as `X-Organization-Id`; the server still verifies the
  membership on every request.
- Biometric unlock is a local convenience gate, not a replacement for server auth; tokens
  remain protected by secure storage.
- Push notification preferences are exposed, but this build does not include a Firebase
  project, so FCM registration/delivery requires adding `google-services.json` /
  `GoogleService-Info.plist` and a token-exchange endpoint before enabling push.

## Status

The Dart source is provided but **was not compiled in this repository's development
environment** because the Flutter SDK is not installed. Run `flutter analyze` and
`flutter build apk` / `flutter build ios --no-codesign` in a Flutter 3.24+ environment.
