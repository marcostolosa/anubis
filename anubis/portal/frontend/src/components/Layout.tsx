import { NavLink, Outlet } from "react-router-dom";

import { useAuth } from "../auth";
import { LLMOnboarding } from "./LLMOnboarding";
import { Logo } from "./Logo";

function NavItem({ to, label }: { to: string; label: string }) {
  return (
    <NavLink
      to={to}
      end
      className={({ isActive }) =>
        `group flex items-center gap-2.5 rounded px-3 py-2 text-sm transition ${
          isActive
            ? "bg-surface-overlay text-ink shadow-[inset_2px_0_0_0] shadow-gold"
            : "text-ink-muted hover:bg-surface-raised hover:text-ink"
        }`
      }
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current opacity-50 group-hover:opacity-90" />
      {label}
    </NavLink>
  );
}

export function Layout() {
  const { user, logout } = useAuth();
  return (
    <div className="flex h-full">
      <aside className="flex w-[244px] shrink-0 flex-col border-r border-line bg-surface/60 backdrop-blur">
        <div className="flex h-14 items-center border-b border-line px-4">
          <Logo />
        </div>
        <nav className="flex-1 space-y-1 p-3">
          <p className="label px-3 pb-1 pt-2">Operacoes</p>
          <NavItem to="/" label="Engajamentos" />
          <p className="label px-3 pb-1 pt-4">Sistema</p>
          <NavItem to="/skills" label="Skills" />
          <NavItem to="/settings" label="Configuracoes" />
        </nav>
        <div className="space-y-3 border-t border-line p-3">
          <div className="rounded border border-gold/20 bg-gold/5 px-3 py-2">
            <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-gold/80">
              Uso autorizado
            </p>
            <p className="mt-0.5 text-[11px] leading-snug text-ink-faint">
              Todo scan exige RoE valida. O guard revalida o escopo.
            </p>
          </div>
          <div className="flex items-center justify-between rounded bg-surface-raised px-3 py-2">
            <div className="min-w-0">
              <p className="truncate text-sm font-medium text-ink">{user?.username}</p>
              <p className="text-[11px] uppercase tracking-wide text-ink-faint">{user?.role}</p>
            </div>
            <button onClick={logout} className="btn-quiet px-2 py-1 text-xs" title="Sair">
              Sair
            </button>
          </div>
        </div>
      </aside>
      <main className="min-w-0 flex-1 overflow-y-auto">
        <Outlet />
      </main>
      <LLMOnboarding />
    </div>
  );
}
