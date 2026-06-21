import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  UserPlus,
  Smartphone,
  KeyRound,
  Fingerprint,
  ScrollText,
  Check,
  ArrowLeft,
  ArrowRight,
  Rocket,
} from "lucide-react";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { cn } from "../lib/cn";

interface Step {
  title: string;
  description: string;
  icon: React.ComponentType<{ className?: string }>;
  action: string;
  path: string;
  detail: string;
}

const steps: Step[] = [
  {
    title: "Create Account",
    description: "Register with email and password",
    icon: UserPlus,
    action: "Register now",
    path: "/register",
    detail:
      "Create your account to start using Multi-Factor Authentication. You'll need a valid email and a strong password.",
  },
  {
    title: "Set Up Authenticator",
    description: "Enable TOTP as your first factor",
    icon: Smartphone,
    action: "Set up MFA",
    path: "/enroll",
    detail:
      "Download Google Authenticator on your phone, scan the QR code, and enter the 6-digit code to activate TOTP.",
  },
  {
    title: "Login with MFA",
    description: "Test the full authentication flow",
    icon: KeyRound,
    action: "Try login",
    path: "/login",
    detail:
      "Login with your email and password, then enter the TOTP code from Google Authenticator. Both factors required!",
  },
  {
    title: "ZKPass Passwordless",
    description: "Zero-knowledge proof authentication",
    icon: Fingerprint,
    action: "Explore ZKPass",
    path: "/zkpass",
    detail:
      "ZKPass uses zk-SNARKs to authenticate without revealing your password. Your UID commitment is stored on-chain.",
  },
  {
    title: "Audit Trail",
    description: "See events anchored to blockchain",
    icon: ScrollText,
    action: "View audits",
    path: "/audit",
    detail:
      "Every authentication event is cryptographically hashed and anchored to the blockchain for tamper-proof auditing.",
  },
];

export function OnboardingPage() {
  const [currentStep, setCurrentStep] = useState(0);
  const navigate = useNavigate();

  const step = steps[currentStep];
  const isLast = currentStep === steps.length - 1;
  const isFirst = currentStep === 0;
  const StepIcon = step.icon;

  return (
    <div className="mx-auto max-w-2xl animate-fade-in">
      {/* Header */}
      <div className="mb-8 text-center">
        <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-2xl bg-primary-50 text-primary-600 dark:bg-primary-500/10 dark:text-primary-400">
          <Rocket className="h-6 w-6" />
        </div>
        <h1 className="text-title text-text">Getting started</h1>
        <p className="mt-1 text-sm text-text-muted">
          Follow these steps to set up your secure authentication
        </p>
      </div>

      {/* Progress stepper */}
      <div className="mb-10 flex items-center">
        {steps.map((s, i) => {
          const Icon = s.icon;
          return (
            <React.Fragment key={i}>
              <button
                onClick={() => setCurrentStep(i)}
                className="flex flex-col items-center gap-2"
                title={s.title}
              >
                <div
                  className={cn(
                    "flex h-10 w-10 items-center justify-center rounded-full border-2 transition-all duration-200",
                    i < currentStep
                      ? "border-primary-500 bg-primary-500 text-white"
                      : i === currentStep
                        ? "border-primary-500 bg-primary-50 text-primary-600 dark:bg-primary-500/10 dark:text-primary-400"
                        : "border-border-default bg-surface-card text-text-subtle",
                  )}
                >
                  {i < currentStep ? (
                    <Check className="h-4 w-4" />
                  ) : (
                    <Icon className="h-4 w-4" />
                  )}
                </div>
                <span className="hidden text-micro font-medium text-text-muted md:block">
                  {s.title.split(" ")[0]}
                </span>
              </button>
              {i < steps.length - 1 && (
                <div
                  className={cn(
                    "relative mx-2 h-0.5 flex-1 rounded-full transition-colors duration-300",
                    i < currentStep ? "bg-primary-500" : "bg-border-default",
                  )}
                />
              )}
            </React.Fragment>
          );
        })}
      </div>

      {/* Step content */}
      <Card padding="lg" className="animate-fade-in" key={currentStep}>
        <div className="mb-6 text-center">
          <div className="mx-auto mb-4 flex h-16 w-16 items-center justify-center rounded-2xl bg-primary-50 text-primary-600 dark:bg-primary-500/10 dark:text-primary-400">
            <StepIcon className="h-8 w-8" />
          </div>
          <h2 className="text-subtitle text-text">{step.title}</h2>
          <p className="mt-2 text-sm text-text-muted">{step.description}</p>
        </div>

        <div className="mb-8 rounded-xl border border-border-default bg-surface-card-hover p-6">
          <p className="text-sm leading-relaxed text-text-muted">
            {step.detail}
          </p>
        </div>

        {/* Footer nav */}
        <div className="flex items-center justify-between">
          <Button
            variant="ghost"
            onClick={() => setCurrentStep(currentStep - 1)}
            disabled={isFirst}
          >
            <ArrowLeft className="h-4 w-4" />
            Back
          </Button>

          <div className="flex gap-3">
            <Button
              variant="outline"
              onClick={() => navigate(step.path)}
            >
              {step.action}
            </Button>
            <Button
              onClick={() => {
                if (isLast) {
                  navigate("/");
                } else {
                  setCurrentStep(currentStep + 1);
                }
              }}
            >
              {isLast ? "Finish" : "Next"}
              {!isLast && <ArrowRight className="h-4 w-4" />}
            </Button>
          </div>
        </div>
      </Card>

      {/* Step counter */}
      <p className="mt-4 text-center text-micro text-text-subtle">
        Step {currentStep + 1} of {steps.length}
      </p>
    </div>
  );
}
