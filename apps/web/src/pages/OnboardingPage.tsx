import React, { useState, useMemo } from "react";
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
import { useI18n } from "../hooks/useI18n";

interface Step {
  title: string;
  description: string;
  icon: React.ComponentType<{ className?: string }>;
  action: string;
  path: string;
  detail: string;
}

const icons = [UserPlus, Smartphone, KeyRound, Fingerprint, ScrollText];
const paths = ["/register", "/enroll/zkauth", "/login", "/enroll/zkpass", "/audit"];

export function OnboardingPage() {
  const { t } = useI18n();
  const [currentStep, setCurrentStep] = useState(0);
  const navigate = useNavigate();

  const steps: Step[] = useMemo(
    () => [
      {
        title: t("onboarding.s1.title"),
        description: t("onboarding.s1.desc"),
        icon: icons[0],
        action: t("onboarding.s1.action"),
        path: paths[0],
        detail: t("onboarding.s1.detail"),
      },
      {
        title: t("onboarding.s2.title"),
        description: t("onboarding.s2.desc"),
        icon: icons[1],
        action: t("onboarding.s2.action"),
        path: paths[1],
        detail: t("onboarding.s2.detail"),
      },
      {
        title: t("onboarding.s3.title"),
        description: t("onboarding.s3.desc"),
        icon: icons[2],
        action: t("onboarding.s3.action"),
        path: paths[2],
        detail: t("onboarding.s3.detail"),
      },
      {
        title: t("onboarding.s4.title"),
        description: t("onboarding.s4.desc"),
        icon: icons[3],
        action: t("onboarding.s4.action"),
        path: paths[3],
        detail: t("onboarding.s4.detail"),
      },
      {
        title: t("onboarding.s5.title"),
        description: t("onboarding.s5.desc"),
        icon: icons[4],
        action: t("onboarding.s5.action"),
        path: paths[4],
        detail: t("onboarding.s5.detail"),
      },
    ],
    [t],
  );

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
        <h1 className="text-title text-text">{t("onboarding.title")}</h1>
        <p className="mt-1 text-sm text-text-muted">
          {t("onboarding.subtitle")}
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
            {t("onboarding.back")}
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
              {isLast ? t("onboarding.finish") : t("onboarding.next")}
              {!isLast && <ArrowRight className="h-4 w-4" />}
            </Button>
          </div>
        </div>
      </Card>

      {/* Step counter */}
      <p className="mt-4 text-center text-micro text-text-subtle">
        {t("onboarding.step", { cur: currentStep + 1, total: steps.length })}
      </p>
    </div>
  );
}
