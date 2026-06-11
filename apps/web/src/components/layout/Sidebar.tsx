import { useState } from "react";
import { NavLink } from "react-router-dom";
import { UserPlus, KeyRound, Fingerprint, ShieldCheck, Link2, Server, CheckCircle2, ShieldX, LogOut } from "lucide-react";

const navItems = [
  { to: "/enroll", label: "Đăng ký MFA", icon: UserPlus },
  { to: "/login", label: "Đăng nhập", icon: KeyRound },
  { to: "/zkpass", label: "ZKPass", icon: Fingerprint },
  { to: "/security", label: "Security", icon: ShieldCheck },
  { to: "/audits", label: "Audit trail", icon: Link2 }
];

interface SidebarProps {
  apiBase: string;
  onApiBaseChange: (url: string) => void;
  health: "checking" | "online" | "offline";
  onCheckHealth: () => void;
  session: boolean;
  onLogout: () => void;
}

export function Sidebar({ apiBase, onApiBaseChange, health, onCheckHealth, session, onLogout }: SidebarProps) {
  const [draft, setDraft] = useState(apiBase);

  const saveApiBase = () => {
    const next = draft.trim().replace(/\/$/, "");
    localStorage.setItem("blockchain-mfa-api", next);
    onApiBaseChange(next);
  };

  return (
    <aside className="flex flex-col gap-6 min-w-0 p-6 bg-sidebar text-white">
      <div className="flex items-center gap-3">
        <span className="grid place-items-center w-11 h-11 rounded-lg bg-accent text-[#05221f]">
          <ShieldCheck size={24} />
        </span>
        <div>
          <strong className="block text-sm">Blockchain MFA</strong>
          <span className="text-xs text-gray-400">Xác thực đa nhân tố</span>
        </div>
      </div>

      <nav className="grid gap-2">
        {navItems.map(item => (
          <NavLink
            key={item.to}
            to={item.to}
            className={({ isActive }) =>
              `flex items-center gap-3 w-full px-3 py-2 rounded-lg text-sm transition-colors
              ${isActive ? "bg-sidebar-hover text-white" : "text-gray-300 hover:bg-sidebar-hover hover:text-white"}`
            }
          >
            <item.icon size={18} />
            <span>{item.label}</span>
          </NavLink>
        ))}
      </nav>

      <div className="mt-auto grid gap-3 p-3.5 border border-[#334762] rounded-lg bg-[#1c2b43]">
        <div className="flex items-center gap-2 text-sm font-bold text-gray-300">
          <Server size={18} />
          <span>API</span>
        </div>
        <div className="grid grid-cols-[1fr_42px] gap-2">
          <input
            value={draft}
            onChange={e => setDraft(e.target.value)}
            className="w-full h-10 px-3 border border-[#334762] rounded-lg bg-[#0e1726] text-white text-sm outline-none"
          />
          <button onClick={saveApiBase} className="w-10 h-10 grid place-items-center bg-[#24344f] rounded-lg hover:bg-[#2d4260]">
            <CheckCircle2 size={18} />
          </button>
        </div>
        <button onClick={onCheckHealth} className="flex items-center gap-2 px-3 py-2 bg-[#0e1726] rounded-lg text-sm hover:bg-[#162033]">
          {health === "online" ? <CheckCircle2 size={16} /> : <ShieldX size={16} />}
          <span>{health === "checking" ? "Đang kiểm tra" : health === "online" ? "Online" : "Offline"}</span>
        </button>
        {session && (
          <button onClick={onLogout} className="flex items-center gap-2 px-3 py-2 bg-[#0e1726] rounded-lg text-sm hover:bg-[#162033]">
            <LogOut size={16} />
            <span>Logout</span>
          </button>
        )}
      </div>
    </aside>
  );
}
