import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { Shell } from "./components/layout/Shell";
import { ThemeInitializer } from "./components/layout/ThemeInitializer";
import { I18nProvider } from "./hooks/useI18n";
import { useSession } from "./hooks/useSession";
import { AuditPage } from "./pages/AuditPage";
import { DashboardPage } from "./pages/DashboardPage";
import { EnrollZkAuthPage } from "./pages/EnrollZkAuthPage";
import { EnrollZkPassPage } from "./pages/EnrollZkPassPage";
import { ForgotPasswordPage } from "./pages/ForgotPasswordPage";
import { LoginPage } from "./pages/LoginPage";
import { OnboardingPage } from "./pages/OnboardingPage";
import { RegisterPage } from "./pages/RegisterPage";
import { SecurityPage } from "./pages/SecurityPage";

function AppRoutes() {
  const { user, loading, isAuthenticated, setTokens, logout } = useSession();

  if (loading) {
    return <div className="flex min-h-screen items-center justify-center bg-bg"><ThemeInitializer /><div className="h-10 w-10 animate-spin rounded-full border-2 border-border-default border-t-primary-600" /></div>;
  }

  return (
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={isAuthenticated ? <Navigate to="/" replace /> : <LoginPage onLogin={setTokens} />} />
        <Route path="/register" element={isAuthenticated ? <Navigate to="/" replace /> : <RegisterPage />} />
        <Route path="/forgot-password" element={isAuthenticated ? <Navigate to="/" replace /> : <ForgotPasswordPage />} />
        <Route path="/*" element={<Shell user={user} onLogout={logout}><Routes>
          <Route path="/" element={isAuthenticated ? <DashboardPage userEmail={user?.email} userName={user?.displayName} /> : <Navigate to="/login" replace />} />
          <Route path="/enroll" element={<Navigate to="/security" replace />} />
          <Route path="/enroll/zkpass" element={isAuthenticated ? <EnrollZkPassPage /> : <Navigate to="/login" replace />} />
          <Route path="/enroll/zkauth" element={isAuthenticated ? <EnrollZkAuthPage /> : <Navigate to="/login" replace />} />
          <Route path="/security" element={isAuthenticated ? <SecurityPage /> : <Navigate to="/login" replace />} />
          <Route path="/audit" element={isAuthenticated ? <AuditPage /> : <Navigate to="/login" replace />} />
          <Route path="/onboarding" element={<OnboardingPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes></Shell>} />
      </Routes>
    </BrowserRouter>
  );
}

export default function App() {
  return <I18nProvider><ThemeInitializer /><AppRoutes /></I18nProvider>;
}
