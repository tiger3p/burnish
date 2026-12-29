import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Search, Moon, Sun, ArrowRight } from 'lucide-react';
import { useTheme } from '../theme/ThemeContext';

export interface CommandAction {
  id: string;
  label: string;
  section: string;
  hint?: string;
  run: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  actions: CommandAction[];
}

export const CommandPalette: React.FC<CommandPaletteProps> = ({ open, onClose, actions }) => {
  const { theme, toggleTheme } = useTheme();
  const [query, setQuery] = useState('');
  const [idx, setIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const allActions = useMemo<CommandAction[]>(
    () => [
      ...actions,
      {
        id: 'toggle-theme',
        label: theme === 'light' ? 'Switch to Dark Mode' : 'Switch to Light Mode',
        section: 'Preferences',
        hint: theme === 'light' ? 'Dark' : 'Light',
        run: toggleTheme,
      },
    ],
    [actions, theme, toggleTheme],
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return allActions;
    return allActions.filter(
      (a) =>
        a.label.toLowerCase().includes(q) ||
        a.section.toLowerCase().includes(q) ||
        (a.hint?.toLowerCase().includes(q) ?? false),
    );
  }, [allActions, query]);

  useEffect(() => {
    if (!open) return;
    setQuery('');
    setIdx(0);
    setTimeout(() => inputRef.current?.focus(), 0);
  }, [open]);

  useEffect(() => {
    setIdx(0);
  }, [query]);

  if (!open) return null;

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      onClose();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      setIdx((i) => Math.min(i + 1, Math.max(0, filtered.length - 1)));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setIdx((i) => Math.max(i - 1, 0));
    } else if (e.key === 'Enter' && filtered[idx]) {
      e.preventDefault();
      filtered[idx].run();
      onClose();
    }
  };

  return (
    <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="cmd-modal" role="dialog" aria-modal="true" aria-label="Command palette" onKeyDown={onKeyDown}>
        <div className="cmd-input-row">
          <Search size={15} className="muted" />
          <input
            ref={inputRef}
            id="cmd-palette-input"
            name="cmd-palette"
            placeholder="Jump to screen, collection, or action..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <span className="kbd">ESC</span>
        </div>
        <div className="cmd-list">
          {filtered.length === 0 ? (
            <div className="empty-state" style={{ padding: 20 }}>No matching commands.</div>
          ) : (
            filtered.map((item, i) => (
              <button
                key={item.id}
                type="button"
                className={`cmd-item ${i === idx ? 'active' : ''}`}
                onMouseEnter={() => setIdx(i)}
                onClick={() => {
                  item.run();
                  onClose();
                }}
              >
                <span className="row" style={{ gap: 8 }}>
                  {item.id === 'toggle-theme' ? (theme === 'light' ? <Moon size={14} /> : <Sun size={14} />) : <ArrowRight size={13} />}
                  <span>{item.label}</span>
                </span>
                <span className="muted" style={{ fontSize: 11 }}>{item.hint ?? item.section}</span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
};
