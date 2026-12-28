import { useEffect, useState } from 'react';
import { Outlet, useLocation } from 'react-router-dom';
import { apiClient } from '../api/client';
import { DemoBanner } from './DemoBanner';
import { Header } from './Header';
import { Sidebar } from './Sidebar';

const ROUTE_TITLES = {
  '/': 'Posture Overview',
  '/findings': 'Security Findings',
  '/s3': 'S3 Security',
  '/iam': 'IAM Security',
  '/cloudtrail': 'CloudTrail Security',
  '/network': 'Network Security',
  '/reports': 'Reports',
  '/scans': 'Scan Control',
};

export function Layout() {
  const location = useLocation();
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [apiStatus, setApiStatus] = useState('checking');
  const [version, setVersion] = useState(null);

  useEffect(() => {
    const controller = new AbortController();
    let active = true;

    apiClient
      .getHealth({ signal: controller.signal })
      .then((health) => {
        if (!active) return;
        setApiStatus('online');
        setVersion(health?.scanner_version || null);
      })
      .catch((err) => {
        if (!active || err?.name === 'AbortError') return;
        setApiStatus('offline');
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, []);

  const title = ROUTE_TITLES[location.pathname] || 'CloudSentinel';

  return (
    <div className="flex min-h-screen bg-[#0b0f17] text-slate-100">
      <Sidebar
        collapsed={collapsed}
        onToggleCollapse={() => setCollapsed((prev) => !prev)}
        mobileOpen={mobileOpen}
        onCloseMobile={() => setMobileOpen(false)}
        version={version}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <DemoBanner />
        <Header
          title={title}
          onOpenMobileMenu={() => setMobileOpen(true)}
          apiStatus={apiStatus}
        />
        <main className="flex-1 overflow-y-auto px-4 py-6 sm:px-6 lg:px-8">
          <div className="mx-auto max-w-7xl">
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
