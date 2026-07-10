import React from "react";
import {
  BrowserRouter,
  Routes,
  Route,
  Navigate,
} from "react-router-dom";
import { Shell } from "./components/layout/Shell";
import { ThemeInitializer } from "./components/layout/ThemeInitializer";
import { I18nProvider } from "./hooks/useI18n";
import { useSession } from "./hooks/useSession";
import { LoginPage } from "./pages/LoginPage";
import { RegisterPage } from "./pages/RegisterPage";
import { DashboardPage } from "./pages/DashboardPage";
import { SecurityPage } from "./pages/SecurityPage";
import { AuditPage } from "./pages/AuditPage";
import { OnboardingPage } from "./pages/OnboardingPage";
import { EnrollWalletMfaPage } from "./pages/EnrollWalletMfaPage";
import {
  AuthenticatedWalletEnrollmentPage,
  WalletMfaEntryPage,
} from "./pages/WalletMfaEntryPage";
import { RecoverWalletPage } from "./pages/RecoverWalletPage";
import { getWalletSetupContext } from "./wallet/setupContext";

export function WalletEnrollmentRoute({ isAuthenticated }: { isAuthenticated: boolean }) {
  const setup = getWalletSetupContext();
  if (!isAuthenticated && !setup) return <Navigate to="/login" replace />;
  if (isAuthenticated) return <AuthenticatedWalletEnrollmentPage />;
  return <EnrollWalletMfaPage setupToken={setup?.setupToken} />;
}

function AppRoutes() {
  const { user, loading, isAuthenticated, setTokens, clearSession, logout } = useSession();

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-bg">
        <ThemeInitializer />
        <div className="text-center">
          <div className="mx-auto mb-4 h-10 w-10 animate-spin rounded-full border-2 border-border-default border-t-primary-600" />
          <p className="text-sm text-text-muted">Loading…</p>
        </div>
      </div>
    );
  }

  return (
    <BrowserRouter>
      <Routes>
        {/* Auth routes — full-screen, no app shell */}
        <Route
          path="/login"
          element={
            isAuthenticated ? (
              <Navigate to="/" replace />
            ) : (
              <LoginPage onLogin={setTokens} />
            )
          }
        />
        <Route
          path="/register"
          element={
            isAuthenticated ? (
              <Navigate to="/" replace />
            ) : (
              <RegisterPage />
            )
          }
        />
        <Route
          path="/recover-wallet"
          element={<RecoverWalletPage onRecoveryAuthorized={clearSession} />}
        />
        <Route
          path="/enroll/wallet-mfa"
          element={<WalletEnrollmentRoute isAuthenticated={isAuthenticated} />}
        />

        {/* App routes — wrapped in Shell */}
        <Route
          path="/*"
          element={
            <Shell
              user={user}
              onLogout={logout}
            >
              <Routes>
                <Route
                  path="/"
                  element={
                    isAuthenticated ? (
                      <DashboardPage
                        userEmail={user?.email}
                        userName={user?.displayName}
                      />
                    ) : (
                      <Navigate to="/login" replace />
                    )
                  }
                />
                <Route
                  path="/enroll"
                  element={<Navigate to="/wallet-mfa" replace />}
                />
                <Route
                  path="/enroll/totp"
                  element={<Navigate to="/wallet-mfa" replace />}
                />
                <Route
                  path="/enroll/zkpass"
                  element={<Navigate to="/wallet-mfa" replace />}
                />
                <Route
                  path="/enroll/zkauth"
                  element={<Navigate to="/wallet-mfa" replace />}
                />
                {/* Legacy /zkpass deep-link → canonical enroll route. */}
                <Route
                  path="/zkpass"
                  element={<Navigate to="/wallet-mfa" replace />}
                />
                <Route
                  path="/wallet-mfa"
                  element={
                    isAuthenticated ? (
                      <WalletMfaEntryPage />
                    ) : (
                      <Navigate to="/login" replace />
                    )
                  }
                />
                <Route
                  path="/security"
                  element={
                    isAuthenticated ? (
                      <SecurityPage />
                    ) : (
                      <Navigate to="/login" replace />
                    )
                  }
                />
                <Route
                  path="/audit"
                  element={
                    isAuthenticated ? (
                      <AuditPage />
                    ) : (
                      <Navigate to="/login" replace />
                    )
                  }
                />
                <Route path="/onboarding" element={<OnboardingPage />} />
                <Route path="*" element={<Navigate to="/" replace />} />
              </Routes>
            </Shell>
          }
        />
      </Routes>
    </BrowserRouter>
  );
}

export default function App() {
  return (
    <I18nProvider>
      <ThemeInitializer />
      <AppRoutes />
    </I18nProvider>
  );
}
