import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { CheckCircle2, AlertCircle, Info, X } from 'lucide-react';

export type ToastKind = 'success' | 'error' | 'info';

interface ToastItem {
  id: number;
  kind: ToastKind;
  message: string;
}

interface ToastApi {
  push: (kind: ToastKind, message: string) => void;
  success: (message: string) => void;
  error: (message: string) => void;
  info: (message: string) => void;
}

const ToastContext = createContext<ToastApi | null>(null);

const AUTO_DISMISS_MS = 3400;
const MAX_TOASTS = 4;

export const ToastProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [items, setItems] = useState<ToastItem[]>([]);
  const seqRef = useRef(1);
  const timersRef = useRef<Map<number, ReturnType<typeof setTimeout>>>(new Map());

  useEffect(() => {
    const timers = timersRef.current;
    return () => {
      for (const t of timers.values()) clearTimeout(t);
      timers.clear();
    };
  }, []);

  const dismiss = useCallback((id: number) => {
    const t = timersRef.current.get(id);
    if (t) {
      clearTimeout(t);
      timersRef.current.delete(id);
    }
    setItems((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const push = useCallback(
    (kind: ToastKind, message: string) => {
      const id = seqRef.current++;
      setItems((prev) => [...prev, { id, kind, message }].slice(-MAX_TOASTS));
      const timer = setTimeout(() => dismiss(id), kind === 'error' ? 5000 : AUTO_DISMISS_MS);
      timersRef.current.set(id, timer);
      // Evict stale timers beyond MAX_TOASTS outside the state updater
      while (timersRef.current.size > MAX_TOASTS) {
        const oldestKey = timersRef.current.keys().next().value;
        if (oldestKey === undefined) break;
        const oldTimer = timersRef.current.get(oldestKey);
        if (oldTimer) clearTimeout(oldTimer);
        timersRef.current.delete(oldestKey);
      }
    },
    [dismiss],
  );

  const api = useMemo<ToastApi>(
    () => ({
      push,
      success: (msg) => push('success', msg),
      error: (msg) => push('error', msg),
      info: (msg) => push('info', msg),
    }),
    [push],
  );

  return (
    <ToastContext.Provider value={api}>
      {children}
      {items.length > 0 && (
        <div className="toast-stack" role="region" aria-label="Notifications">
          {items.map((item) => (
            <div
              key={item.id}
              role={item.kind === 'error' ? 'alert' : 'status'}
              aria-live="polite"
              className={`toast-item toast-${item.kind}`}
            >
              {item.kind === 'success' && <CheckCircle2 size={14} className="toast-icon" />}
              {item.kind === 'error' && <AlertCircle size={14} className="toast-icon" />}
              {item.kind === 'info' && <Info size={14} className="toast-icon" />}
              <span className="toast-msg">{item.message}</span>
              <button
                type="button"
                className="toast-close"
                aria-label="Dismiss notification"
                onClick={() => dismiss(item.id)}
              >
                <X size={12} />
              </button>
            </div>
          ))}
        </div>
      )}
    </ToastContext.Provider>
  );
};

export function useToast(): ToastApi {
  const ctx = useContext(ToastContext);
  if (!ctx) {
    throw new Error('useToast must be used within ToastProvider');
  }
  return ctx;
}
