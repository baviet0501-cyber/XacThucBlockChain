import { useEffect, useCallback, useState } from "react";
import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import { Shell, Sidebar, Topbar } from "./components/layout";
import { EnrollPage, LoginPage, ZkPassPage, SecurityPage, AuditsPage, OnboardingPage } from "./pages";
import { useSession, useHealth, useAudits, useToast } from "./hooks";
import { apiRequest, getDefaultApiBase } from "./api";
import type { OverviewResponse, SessionState } from "./types";

function App() {
  const [apiBase, setApiBase] = useState(getDefaultApiBase);
  const { session, save, refresh, logout } = useSession(apiBase);
  const { health, check } = useHealth(apiBase);
  const { messages, addToast, dismiss } = useToast();
  const onError = useCallback((msg: string) => addToast("error", msg), [addToast]);
  const { audits, stats, refresh: refreshAudits } = useAudits(apiBase, onError);
  const [overview, setOverview] = useState<OverviewResponse | null>(null);

  useEffect(() => { refresh(); }, [apiBase]);

  const fetchOverview = useCallback(async () => {
    if (!session) return;
    try {
      const data = await apiRequest<OverviewResponse>(apiBase, "/v1/security/overview");
      setOverview(data);
    } catch {
      onError("Không thể tải security overview");
    }
  }, [apiBase, session, onError]);

  const handleZkPassLogin = useCallback((s: SessionState) => {
    save(s);
    addToast("success", "ZKPass login thành công");
    refreshAudits();
  }, [save, addToast, refreshAudits]);

  return (
    <BrowserRouter>
      <Shell
        sidebar={
          <Sidebar
            apiBase={apiBase}
            onApiBaseChange={setApiBase}
            health={health}
            onCheckHealth={check}
            session={!!session}
            onLogout={logout}
          />
        }
        topbar={<Topbar eyebrow="MFA + immutable audit" title="Blockchain MFA" stats={stats} />}
        toasts={messages}
        onDismissToast={dismiss}
      >
        <Routes>
          <Route path="/" element={localStorage.getItem("blockchain-mfa-onboarded") ? <Navigate to="/enroll" replace /> : <Navigate to="/welcome" replace />} />
          <Route path="/welcome" element={<OnboardingPage />} />
          <Route path="/enroll" element={<EnrollPage apiBase={apiBase} onSuccess={() => { refreshAudits(); addToast("success", "MFA đã kích hoạt"); }} />} />
          <Route path="/login" element={<LoginPage apiBase={apiBase} session={session} onLogin={(s) => { save(s); addToast("success", "Đăng nhập thành công"); refreshAudits(); }} />} />
          <Route path="/zkpass" element={<ZkPassPage apiBase={apiBase} session={session} onLogin={handleZkPassLogin} />} />
          <Route path="/security" element={<SecurityPage session={session} overview={overview} onRefresh={fetchOverview} />} />
          <Route path="/audits" element={<AuditsPage audits={audits} onRefresh={refreshAudits} />} />
        </Routes>
      </Shell>
    </BrowserRouter>
  );
}

export default App;
