import { Navigate, Outlet, Route, Routes, useLocation } from "react-router-dom";
import { AppShell, PageLoader } from "@/components/layout";
import { useAuth } from "@/lib/auth";
import { AcceptInvitePage, ForgotPasswordPage, LoginPage, NotFoundPage, RegisterPage, ResetPasswordPage, VerifyEmailPage } from "@/pages/auth";
import { DashboardPage } from "@/pages/dashboard";
import { AssetsPage, AssetDetailPage } from "@/pages/assets";
import { AssessmentsPage, AssessmentDetailPage } from "@/pages/assessments";
import { FindingsPage, FindingDetailPage } from "@/pages/findings";
import { ProjectsPage, ProjectDetailPage } from "@/pages/projects";
import { ReportsPage } from "@/pages/reports";
import { AnalyticsPage } from "@/pages/analytics";
import { GraphPage } from "@/pages/graph";
import { AssistantPage } from "@/pages/assistant";
import { TeamPage } from "@/pages/team";
import { NotificationsPage } from "@/pages/notifications";
import { BillingPage } from "@/pages/billing";
import { AuditPage } from "@/pages/audit";
import { SettingsPage } from "@/pages/settings";
import { IntegrationsPage } from "@/pages/integrations";
import { AdminPage } from "@/pages/admin";

function Protected() {
  const { loading, authenticated } = useAuth();
  const location = useLocation();
  if (loading) return <PageLoader message="Restoring session" />;
  if (!authenticated) {
    return <Navigate to="/login" replace state={{ from: `${location.pathname}${location.search}` }} />;
  }
  return <Outlet />;
}

function AdminOnly() {
  const { user } = useAuth();
  if (!user?.is_platform_admin) return <Navigate to="/" replace />;
  return <Outlet />;
}

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/register" element={<RegisterPage />} />
      <Route path="/verify-email" element={<VerifyEmailPage />} />
      <Route path="/forgot-password" element={<ForgotPasswordPage />} />
      <Route path="/reset-password" element={<ResetPasswordPage />} />
      <Route path="/accept-invite" element={<AcceptInvitePage />} />

      <Route element={<Protected />}>
        <Route element={<AppShell />}>
          <Route index element={<DashboardPage />} />
          <Route path="assets" element={<AssetsPage />} />
          <Route path="assets/:id" element={<AssetDetailPage />} />
          <Route path="assessments" element={<AssessmentsPage />} />
          <Route path="assessments/:id" element={<AssessmentDetailPage />} />
          <Route path="findings" element={<FindingsPage />} />
          <Route path="findings/:id" element={<FindingDetailPage />} />
          <Route path="projects" element={<ProjectsPage />} />
          <Route path="projects/:id" element={<ProjectDetailPage />} />
          <Route path="reports" element={<ReportsPage />} />
          <Route path="analytics" element={<AnalyticsPage />} />
          <Route path="graph" element={<GraphPage />} />
          <Route path="assistant" element={<AssistantPage />} />
          <Route path="team" element={<TeamPage />} />
          <Route path="notifications" element={<NotificationsPage />} />
          <Route path="billing" element={<BillingPage />} />
          <Route path="audit" element={<AuditPage />} />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="settings/integrations" element={<IntegrationsPage />} />
          <Route element={<AdminOnly />}>
            <Route path="admin" element={<AdminPage />} />
          </Route>
          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Route>
    </Routes>
  );
}
