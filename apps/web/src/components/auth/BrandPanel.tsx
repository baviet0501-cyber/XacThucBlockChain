import React from "react";
import {
  ShieldCheck,
  Fingerprint,
  ScrollText,
  KeyRound,
} from "lucide-react";

export function BrandPanel({
  title,
  subtitle,
}: {
  title: string;
  subtitle: string;
}) {
  const features = [
    {
      icon: Fingerprint,
      title: "Passwordless ZK",
      desc: "Login with zero-knowledge proofs — no secret ever leaves your device.",
    },
    {
      icon: KeyRound,
      title: "Multi-factor Auth",
      desc: "TOTP, zkAuth, and ZKPass factors unified in one security hub.",
    },
    {
      icon: ScrollText,
      title: "On-chain Audit",
      desc: "Every auth event anchored to the blockchain, tamper-proof.",
    },
  ];

  return (
    <div className="relative hidden w-1/2 flex-col justify-between overflow-hidden bg-gradient-to-br from-primary-800 via-primary-900 to-surface-950 p-12 text-white lg:flex">
      {/* Animated gradient background */}
      <div
        className="absolute inset-0 opacity-60 animate-gradient-shift"
        style={{
          backgroundSize: "200% 200%",
          backgroundImage:
            "linear-gradient(135deg, rgba(99,102,241,0.3) 0%, rgba(147,51,234,0.2) 25%, rgba(99,102,241,0.3) 50%, rgba(147,51,234,0.15) 75%, rgba(99,102,241,0.3) 100%)",
        }}
      />

      {/* Grid + glows */}
      <div className="bg-grid absolute inset-0 opacity-30" />
      <div className="absolute -left-24 -top-24 h-72 w-72 rounded-full bg-primary-500/25 blur-3xl" />
      <div className="absolute -bottom-32 -right-16 h-80 w-80 rounded-full bg-accent-purple-500/15 blur-3xl" />

      {/* Logo */}
      <div className="relative z-10 flex items-center gap-3">
        <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-white/10 backdrop-blur-sm">
          <ShieldCheck className="h-5 w-5" />
        </div>
        <div>
          <p className="text-lg font-bold leading-tight">BlockMFA</p>
          <p className="text-xs text-white/50">Authentication Suite</p>
        </div>
      </div>

      {/* Content */}
      <div className="relative z-10 max-w-md">
        <h1 className="text-3xl font-bold leading-tight tracking-tight">
          {title}
        </h1>
        <p className="mt-3 text-base leading-relaxed text-white/60">
          {subtitle}
        </p>

        <div className="mt-10 space-y-4 stagger-children">
          {features.map((f) => {
            const Icon = f.icon;
            return (
              <div key={f.title} className="flex items-start gap-3">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-white/10 backdrop-blur-sm">
                  <Icon className="h-4 w-4" />
                </div>
                <div>
                  <p className="text-sm font-semibold">{f.title}</p>
                  <p className="text-xs leading-relaxed text-white/50">
                    {f.desc}
                  </p>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Footer */}
      <p className="relative z-10 text-micro text-white/30">
        © {new Date().getFullYear()} BlockMFA · Zero-trust authentication
      </p>
    </div>
  );
}
