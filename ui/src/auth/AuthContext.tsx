import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { apiRequest, getBearerKey, setBearerKey, setCsrfToken, setUnauthorizedHandler } from '../api/client';
import type { LoginResponse, PrincipalInfo } from '../api/types';

export type KindAction = 'read' | 'write' | 'delete' | 'by_query';

interface AuthState {
  loading: boolean;
  principal: PrincipalInfo | null;
  authMode: 'cookie' | 'api_key' | 'none';
  loginWithPassword: (username: string, password: string) => Promise<void>;
  loginWithApiKey: (apiKey: string) => Promise<void>;
  logout: () => Promise<void>;
  refreshMe: () => Promise<void>;
  hasClusterPerm: (perm: string) => boolean;
  hasKindAction: (targetKind: string, action: KindAction) => boolean;
  hasAnyKindAction: (action: KindAction) => boolean;
  canAccessData: () => boolean;
}

const AuthContext = createContext<AuthState | null>(null);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [loading, setLoading] = useState(true);
  const [principal, setPrincipal] = useState<PrincipalInfo | null>(null);
  const [authMode, setAuthMode] = useState<'cookie' | 'api_key' | 'none'>('none');

  const refreshMe = useCallback(async () => {
    try {
      const me = await apiRequest<PrincipalInfo>('GET', '/v1/auth/me');
      if (me.csrf_token) setCsrfToken(me.csrf_token);
      setPrincipal(me);
      setAuthMode(getBearerKey() ? 'api_key' : 'cookie');
    } catch {
      setBearerKey('');
      setCsrfToken('');
      setPrincipal(null);
      setAuthMode('none');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setPrincipal(null);
      setAuthMode('none');
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  useEffect(() => {
    void refreshMe();
  }, [refreshMe]);

  const loginWithPassword = useCallback(async (username: string, password: string) => {
    setBearerKey('');
    const res = await apiRequest<LoginResponse>('POST', '/v1/auth/login', { username, password });
    setCsrfToken(res.csrf_token);
    setPrincipal({ ...res.principal, csrf_token: res.csrf_token });
    setAuthMode('cookie');
  }, []);

  const loginWithApiKey = useCallback(async (apiKey: string) => {
    setCsrfToken('');
    setBearerKey(apiKey.trim());
    try {
      const me = await apiRequest<PrincipalInfo>('GET', '/v1/auth/me');
      setPrincipal(me);
      setAuthMode('api_key');
    } catch (err) {
      setBearerKey('');
      setPrincipal(null);
      setAuthMode('none');
      throw err;
    }
  }, []);

  const logout = useCallback(async () => {
    try {
      if (!getBearerKey()) {
        await apiRequest('POST', '/v1/auth/logout');
      }
    } catch {
      // ignore network error during logout
    }
    setBearerKey('');
    setCsrfToken('');
    setPrincipal(null);
    setAuthMode('none');
  }, []);

  const hasClusterPerm = useCallback(
    (perm: string) => {
      if (!principal) return false;
      return principal.cluster_perms.includes('*') || principal.cluster_perms.includes(perm);
    },
    [principal],
  );

  const hasKindAction = useCallback(
    (targetKind: string, action: KindAction) => {
      if (!principal) return false;
      if (principal.cluster_perms.includes('*')) return true;
      return principal.kinds.some((r) => {
        const matches =
          r.pattern === '*' ||
          r.pattern === targetKind ||
          (r.pattern.endsWith('*') && targetKind.startsWith(r.pattern.slice(0, -1)));
        return matches && (r.actions.includes(action) || r.actions.includes('*'));
      });
    },
    [principal],
  );

  const hasAnyKindAction = useCallback(
    (action: KindAction) => {
      if (!principal) return false;
      if (principal.cluster_perms.includes('*')) return true;
      return principal.kinds.some((r) => r.actions.includes(action) || r.actions.includes('*'));
    },
    [principal],
  );

  const canAccessData = useCallback(() => {
    if (!principal) return false;
    if (principal.cluster_perms.includes('*')) return true;
    return principal.kinds.some((r) => r.actions.length > 0);
  }, [principal]);

  return (
    <AuthContext.Provider
      value={{
        loading,
        principal,
        authMode,
        loginWithPassword,
        loginWithApiKey,
        logout,
        refreshMe,
        hasClusterPerm,
        hasKindAction,
        hasAnyKindAction,
        canAccessData,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
