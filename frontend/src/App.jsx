import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { Layout } from './components/Layout';
import { ModeProvider } from './context/ModeContext';
import { CloudTrailSecurityPage } from './pages/CloudTrailSecurityPage';
import { FindingsPage } from './pages/FindingsPage';
import { IamSecurityPage } from './pages/IamSecurityPage';
import { NetworkSecurityPage } from './pages/NetworkSecurityPage';
import { OverviewPage } from './pages/OverviewPage';
import { ReportsPage } from './pages/ReportsPage';
import { S3SecurityPage } from './pages/S3SecurityPage';
import { ScanControlPage } from './pages/ScanControlPage';

export function AppRoutes() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/findings" element={<FindingsPage />} />
        <Route path="/s3" element={<S3SecurityPage />} />
        <Route path="/iam" element={<IamSecurityPage />} />
        <Route path="/cloudtrail" element={<CloudTrailSecurityPage />} />
        <Route path="/network" element={<NetworkSecurityPage />} />
        <Route path="/reports" element={<ReportsPage />} />
        <Route path="/scans" element={<ScanControlPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}

export default function App() {
  return (
    <ModeProvider initialMode="demo">
      <BrowserRouter>
        <AppRoutes />
      </BrowserRouter>
    </ModeProvider>
  );
}
