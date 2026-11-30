import { useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import {
  type LucideIcon,
  Crosshair,
  LogOut,
  PanelLeftClose,
  PanelLeftOpen,
  Settings,
  ShieldCheck,
  Sparkles,
} from "lucide-react";

import { useAuth } from "../auth";
import { LLMOnboarding } from "./LLMOnboarding";
import { Logo } from "./Logo";

const SIDEBAR_KEY = "anubis:sidebar:collapsed";

function NavItem({
  to,
  label,
  icon: Icon,
  collapsed,
}: {
  to: string;
  label: string;
  icon: LucideIcon;
  collapsed: boolean;
}) {
  return (
    <NavLink
      to={to}
      end
      title={collapsed ? label : undefined}
      className={({ isActive }) =>
        `group flex items-center rounded text-sm transition ${
          collapsed ? "justify-center px-0 py-2.5" : "gap-2.5 px-3 py-2"
        } ${
          isActive
            ? "bg-surface-overlay text-ink shadow-[inset_2px_0_0_0] shadow-gold"
            : "text-ink-muted hover:bg-surface-raised hover:text-ink"
        }`
      }
    >
      <Icon className="h-4 w-4 shrink-0 opacity-80 group-hover:opacity-100" />
      {!collapsed && <span className="truncate">{label}</span>}
    </NavLink>
  );
}

export function Layout() {
  const { user, logout } = useAuth();
  const [collapsed, setCollapsed] = useState(() => {
    try {
      return localStorage.getItem(SIDEBAR_KEY) === "1";
    } catch {
      return false;
    }
  });
  const toggle = () => {
    setCollapsed((prev) => {
      const next = !prev;
      try {
        localStorage.setItem(SIDEBAR_KEY, next ? "1" : "0");
      } catch {
        /* localStorage indisponivel: estado so em memoria */
      }
      return next;
    });
  };

  return (
    <div className="flex h-full">
      <aside
        className={`flex shrink-0 flex-col border-r border-line bg-surface/60 backdrop-blur transition-[width] duration-200 ease-out ${
          collapsed ? "w-[64px]" : "w-[244px]"
        }`}
      >
        {/* Cabecalho: a logo 4NUB15 fica SEMPRE visivel (compacta quando recolhido). */}
        <div
          className={`flex h-14 items-center border-b border-line ${
            collapsed ? "justify-center px-0" : "justify-between px-4"
          }`}
        >
          <Logo compact={collapsed} />
          {!collapsed && (
            <button
              type="button"
              onClick={toggle}
              className="btn-quiet rounded p-1.5 text-ink-muted hover:text-ink"
              title="Recolher painel"
              aria-label="Recolher painel"
            >
              <PanelLeftClose className="h-4 w-4" />
            </button>
          )}
        </div>

        {collapsed && (
          <div className="flex justify-center border-b border-line py-2">
            <button
              type="button"
              onClick={toggle}
              className="btn-quiet rounded p-1.5 text-ink-muted hover:text-ink"
              title="Expandir painel"
              aria-label="Expandir painel"
            >
              <PanelLeftOpen className="h-4 w-4" />
            </button>
          </div>
        )}

        <nav className={`flex-1 space-y-1 ${collapsed ? "px-2 py-3" : "p-3"}`}>
          {!collapsed && <p className="label px-3 pb-1 pt-2">Operacoes</p>}
          <NavItem to="/" label="Engajamentos" icon={Crosshair} collapsed={collapsed} />
          {!collapsed && <p className="label px-3 pb-1 pt-4">Sistema</p>}
          {collapsed && <div className="my-2 border-t border-line/60" />}
          <NavItem to="/skills" label="Skills" icon={Sparkles} collapsed={collapsed} />
          <NavItem to="/settings" label="Configuracoes" icon={Settings} collapsed={collapsed} />
        </nav>

        <div className={`space-y-3 border-t border-line ${collapsed ? "px-2 py-3" : "p-3"}`}>
          {collapsed ? (
            <div className="flex justify-center text-gold/70" title="Uso autorizado: todo scan exige RoE valida.">
              <ShieldCheck className="h-4 w-4" />
            </div>
          ) : (
            <div className="rounded border border-gold/20 bg-gold/5 px-3 py-2">
              <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-gold/80">
                Uso autorizado
              </p>
              <p className="mt-0.5 text-[11px] leading-snug text-ink-faint">
                Todo scan exige RoE valida. O guard revalida o escopo.
              </p>
            </div>
          )}

          {collapsed ? (
            <button
              onClick={logout}
              className="btn-quiet flex w-full items-center justify-center rounded py-2 text-ink-muted hover:text-ink"
              title={`${user?.username ?? ""} - Sair`}
              aria-label="Sair"
            >
              <LogOut className="h-4 w-4" />
            </button>
          ) : (
            <div className="flex items-center justify-between rounded bg-surface-raised px-3 py-2">
              <div className="min-w-0">
                <p className="truncate text-sm font-medium text-ink">{user?.username}</p>
                <p className="text-[11px] uppercase tracking-wide text-ink-faint">{user?.role}</p>
              </div>
              <button onClick={logout} className="btn-quiet px-2 py-1 text-xs" title="Sair">
                Sair
              </button>
            </div>
          )}
        </div>
      </aside>
      <main className="min-w-0 flex-1 overflow-y-auto">
        <Outlet />
      </main>
      <LLMOnboarding />
    </div>
  );
}
