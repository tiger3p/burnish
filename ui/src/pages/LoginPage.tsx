import React, { useState } from 'react';
import { Moon, Sun, KeyRound, Lock } from 'lucide-react';
import { ApiError } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { BurnishLockup } from '../components/BrandLogo';
import { useTheme } from '../theme/ThemeContext';

export const LoginPage: React.FC = () => {
  const { loginWithPassword, loginWithApiKey } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const [mode, setMode] = useState<'password' | 'apikey'>('password');
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const onSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      if (mode === 'password') {
        await loginWithPassword(username.trim(), password);
      } else {
        await loginWithApiKey(apiKey.trim());
      }
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.detail ? `${err.code}: ${err.detail}` : err.code);
      } else {
        setError('Authentication failed');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="login-shell">
      <div style={{ position: 'fixed', top: 16, right: 16 }}>
        <button type="button" className="btn btn-sm" onClick={toggleTheme} aria-label="Toggle theme">
          {theme === 'light' ? <Moon size={13} /> : <Sun size={13} />}
          {theme === 'light' ? 'Dark' : 'Light'}
        </button>
      </div>

      <div className="login-card">
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginBottom: 20 }}>
          <BurnishLockup theme={theme} height={36} />
          <div className="muted" style={{ fontSize: 12, paddingLeft: 2 }}>
            Distributed Multi-Raft Search &amp; Join Engine
          </div>
        </div>

        <div className="segmented" style={{ width: '100%', display: 'grid', gridTemplateColumns: '1fr 1fr', marginBottom: 18 }}>
          <button type="button" className={mode === 'password' ? 'active' : ''} onClick={() => { setMode('password'); setError(null); }}>
            <span className="row" style={{ justifyContent: 'center', gap: 5 }}><Lock size={12} /> Username &amp; Password</span>
          </button>
          <button type="button" className={mode === 'apikey' ? 'active' : ''} onClick={() => { setMode('apikey'); setError(null); }}>
            <span className="row" style={{ justifyContent: 'center', gap: 5 }}><KeyRound size={12} /> Scoped API Key</span>
          </button>
        </div>

        {error && <div className="alert alert-error">{error}</div>}

        <form onSubmit={onSubmit}>
          {mode === 'password' ? (
            <>
              <div className="field">
                <label htmlFor="login-username">Username</label>
                <input
                  id="login-username"
                  name="username"
                  type="text"
                  autoComplete="username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  required
                  autoFocus
                />
              </div>
              <div className="field">
                <label htmlFor="login-password">Password</label>
                <input
                  id="login-password"
                  name="password"
                  type="password"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
              </div>
            </>
          ) : (
            <div className="field">
              <label htmlFor="login-apikey">API Key Secret</label>
              <input
                id="login-apikey"
                name="api_key"
                type="password"
                autoComplete="off"
                className="code"
                placeholder="brn_<id>_<secret>"
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
                required
                autoFocus
              />
              <div className="field-hint">Kept in tab sessionStorage only; cleared automatically on logout or 401.</div>
            </div>
          )}

          <button type="submit" className="btn btn-primary" style={{ width: '100%', padding: '8px 12px', marginTop: 4 }} disabled={submitting}>
            {submitting ? 'Signing in...' : 'Sign In'}
          </button>
        </form>

        <div className="muted" style={{ fontSize: 11.5, marginTop: 16, textAlign: 'center' }}>
          Sessions use signed <code>HttpOnly; SameSite=Strict</code> cookies + CSRF protection.
        </div>
      </div>
    </div>
  );
};
