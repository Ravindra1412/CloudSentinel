import { createContext, useContext, useMemo, useState } from 'react';

const ModeContext = createContext(null);

export const DEMO_BANNER_TEXT = 'DEMO DATA – SIMULATED AWS FINDINGS';

/**
 * Provides explicit application data-mode state ('demo' | 'live').
 * Defaults to 'demo' so the dashboard works safely without AWS credentials.
 * Never persists credentials or secrets in browser storage.
 */
export function ModeProvider({ children, initialMode = 'demo' }) {
  const [mode, setMode] = useState(initialMode === 'live' ? 'live' : 'demo');

  const value = useMemo(
    () => ({
      mode,
      isDemoMode: mode === 'demo',
      isLiveMode: mode === 'live',
      setMode: (nextMode) => {
        if (nextMode === 'demo' || nextMode === 'live') {
          setMode(nextMode);
        }
      },
    }),
    [mode]
  );

  return <ModeContext.Provider value={value}>{children}</ModeContext.Provider>;
}

export function useMode() {
  const ctx = useContext(ModeContext);
  if (!ctx) {
    throw new Error('useMode must be used within a ModeProvider');
  }
  return ctx;
}
