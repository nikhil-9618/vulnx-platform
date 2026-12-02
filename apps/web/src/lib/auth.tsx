import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api, ApiError, getActiveOrg, refreshSession, setAccessToken, setActiveOrg as persistOrg } from "./api";
import type { Me, Membership, User } from "./types";

interface AuthValue {
  user: User | null;
  memberships: Membership[];
  permissions: Set<string>;
  activeOrgId: string | null;
  activeMembership: Membership | null;
  loading: boolean;
  authenticated: boolean;
  login: (email: string, password: string) => Promise<{ mfaRequired: boolean; challengeToken?: string }>;
  verifyMfa: (challengeToken: string, code: string) => Promise<void>;
  register: (input: { email: string; password: string; full_name: string; organization_name?: string }) => Promise<string | null>;
  logout: () => Promise<void>;
  selectOrg: (orgId: string) => Promise<void>;
  refresh: () => Promise<void>;
  can: (permission: string) => boolean;
}

const AuthContext = createContext<AuthValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const [me, setMe] = useState<Me | null>(null);
  const [activeOrgId, setActiveOrgId] = useState<string | null>(getActiveOrg());
  const [loading, setLoading] = useState(true);
  const [authenticated, setAuthenticated] = useState(false);

  const loadMe = useCallback(async () => {
    try {
      const data = await api.get<Me>("/auth/me");
      setMe(data);
      setAuthenticated(true);
      const current = getActiveOrg();
      const membership = data.memberships.find((m) => m.organization_id === current) ?? data.memberships[0];
      if (membership && membership.organization_id !== current) {
        persistOrg(membership.organization_id);
        setActiveOrgId(membership.organization_id);
        const refreshed = await api.get<Me>("/auth/me");
        setMe(refreshed);
      }
      return true;
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        setAuthenticated(false);
        setMe(null);
        return false;
      }
      // Authenticated but organization resolution failed: keep the session, surface the error in pages.
      setAuthenticated(true);
      return false;
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      const refreshed = await refreshSession();
      if (cancelled) return;
      if (refreshed) await loadMe();
      if (!cancelled) setLoading(false);
    })();
    return () => {
      cancelled = true;
    };
  }, [loadMe]);

  const applyTokenResponse = useCallback(
    async (token: string, membershipOrg?: string) => {
      setAccessToken(token);
      if (membershipOrg) {
        persistOrg(membershipOrg);
        setActiveOrgId(membershipOrg);
      }
      await loadMe();
      setAuthenticated(true);
    },
    [loadMe],
  );

  const login = useCallback(
    async (email: string, password: string) => {
      const result = await api.post<{ access_token?: string; mfa_required?: boolean; challenge_token?: string; memberships?: Membership[] }>(
        "/auth/login",
        { email, password },
      );
      if (result.mfa_required) {
        return { mfaRequired: true, challengeToken: result.challenge_token };
      }
      if (!result.access_token) throw new Error("The server did not return a session");
      await applyTokenResponse(result.access_token, result.memberships?.[0]?.organization_id);
      return { mfaRequired: false };
    },
    [applyTokenResponse],
  );

  const verifyMfa = useCallback(
    async (challengeToken: string, code: string) => {
      const result = await api.post<{ access_token: string; memberships: Membership[] }>("/auth/mfa/verify", {
        challenge_token: challengeToken,
        code,
      });
      await applyTokenResponse(result.access_token, result.memberships?.[0]?.organization_id);
    },
    [applyTokenResponse],
  );

  const register = useCallback(
    async (input: { email: string; password: string; full_name: string; organization_name?: string }) => {
      const result = await api.post<{ access_token: string; memberships: Membership[]; verification_token?: string }>(
        "/auth/register",
        input,
      );
      await applyTokenResponse(result.access_token, result.memberships?.[0]?.organization_id);
      return result.verification_token ?? null;
    },
    [applyTokenResponse],
  );

  const logout = useCallback(async () => {
    try {
      await api.post("/auth/logout", { all_sessions: false });
    } catch {
      /* session may already be gone */
    }
    setAccessToken(null);
    persistOrg(null);
    setActiveOrgId(null);
    setMe(null);
    setAuthenticated(false);
    queryClient.clear();
  }, [queryClient]);

  const selectOrg = useCallback(
    async (orgId: string) => {
      persistOrg(orgId);
      setActiveOrgId(orgId);
      queryClient.clear();
      await loadMe();
    },
    [loadMe, queryClient],
  );

  const refresh = useCallback(async () => {
    await loadMe();
  }, [loadMe]);

  const permissions = useMemo(() => new Set(me?.permissions ?? []), [me]);
  const activeMembership = useMemo(
    () => me?.memberships.find((m) => m.organization_id === activeOrgId) ?? me?.memberships[0] ?? null,
    [me, activeOrgId],
  );

  const value = useMemo<AuthValue>(
    () => ({
      user: me?.user ?? null,
      memberships: me?.memberships ?? [],
      permissions,
      activeOrgId: activeMembership?.organization_id ?? activeOrgId,
      activeMembership,
      loading,
      authenticated,
      login,
      verifyMfa,
      register,
      logout,
      selectOrg,
      refresh,
      can: (permission: string) => permissions.has(permission),
    }),
    [me, permissions, activeMembership, activeOrgId, loading, authenticated, login, verifyMfa, register, logout, selectOrg, refresh],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) throw new Error("useAuth must be used inside AuthProvider");
  return context;
}
