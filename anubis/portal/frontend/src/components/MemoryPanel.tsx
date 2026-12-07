import { useEffect, useMemo, useState } from "react";
import { CheckCircle2, CircleDot, History, Sparkles } from "lucide-react";

import { api } from "../api";
import type { FindingBrief, ScanMemory } from "../types";

/**
 * Memoria do alvo: diff dos findings deste run com o ultimo teste anterior no
 * MESMO alvo. Responde "o que foi corrigido, o que persiste e o que e novo"
 * desde a ultima vez. Fica oculto quando nao ha teste anterior (nada a comparar).
 */
export function MemoryPanel({ scanId, live }: { scanId: string; live: boolean }) {
  const [data, setData] = useState<ScanMemory | null>(null);

  useEffect(() => {
    let active = true;
    let timer = 0;
    async function tick() {
      try {
        const d = await api.getScanMemory(scanId);
        if (active) setData(d);
      } catch {
        /* sem memoria disponivel: mantem o ultimo estado */
      }
      // Durante o run os findings crescem, entao reavalia devagar; parado, fixa.
      if (active && live) timer = window.setTimeout(tick, 8000);
    }
    void tick();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [scanId, live]);

  const total = useMemo(
    () => (data ? data.fixed.length + data.still_open.length + data.new.length : 0),
    [data],
  );

  // Sem teste anterior no mesmo alvo: nada a comparar, painel some.
  if (data === null || data.previous_scan_id === null) return null;

  return (
    <section className="panel flex flex-col overflow-hidden p-0">
      <header className="flex items-center gap-2 border-b border-line px-4 py-2.5">
        <History className="h-4 w-4 text-gold" />
        <h3 className="label">Memória do alvo</h3>
        <span className="text-[11px] text-ink-faint">
          vs. último teste{data.previous_date ? ` (${data.previous_date})` : ""}
        </span>
        <span className="chip ml-auto font-mono text-[10px]">{total} findings</span>
      </header>

      <div className="grid gap-4 px-4 py-3 md:grid-cols-3">
        <Group
          icon={<CheckCircle2 className="h-3.5 w-3.5 text-ok" />}
          label="Corrigidos"
          hint="sumiram desde o último teste"
          tone="text-ok"
          accent="border-l-ok/60"
          items={data.fixed}
          empty="nenhum corrigido"
        />
        <Group
          icon={<CircleDot className="h-3.5 w-3.5 text-amber-400" />}
          label="Ainda abertos"
          hint="persistem dos dois testes"
          tone="text-amber-400"
          accent="border-l-amber-400/60"
          items={data.still_open}
          empty="nenhum pendente"
        />
        <Group
          icon={<Sparkles className="h-3.5 w-3.5 text-sev-high" />}
          label="Novos"
          hint="não estavam antes"
          tone="text-sev-high"
          accent="border-l-sev-high/60"
          items={data.new}
          empty="nenhum novo"
        />
      </div>
    </section>
  );
}

function Group({
  icon,
  label,
  hint,
  tone,
  accent,
  items,
  empty,
}: {
  icon: React.ReactNode;
  label: string;
  hint: string;
  tone: string;
  accent: string;
  items: FindingBrief[];
  empty: string;
}) {
  return (
    <div>
      <div className="mb-1 flex items-center gap-1.5 font-mono">
        {icon}
        <span className={`text-[10.5px] font-bold uppercase tracking-[0.12em] ${tone}`}>{label}</span>
        <span className="text-[10.5px] text-ink-faint">[{items.length}]</span>
      </div>
      <p className="mb-1.5 text-[10.5px] text-ink-faint">{hint}</p>
      {items.length === 0 ? (
        <p className="rounded-md border border-line bg-surface/40 px-2.5 py-2 text-[11px] text-ink-faint">
          {empty}
        </p>
      ) : (
        <ul className={`overflow-hidden rounded-md border border-line border-l-2 bg-surface/40 ${accent}`}>
          {items.map((f, i) => (
            <li
              key={`${f.title}-${i}`}
              className="flex items-start gap-2 border-b border-line/40 px-2.5 py-1.5 text-left last:border-0"
            >
              <span className="mt-0.5 shrink-0 rounded border border-line bg-base/60 px-1 font-mono text-[9px] uppercase tracking-wide text-ink-muted">
                {f.severity}
              </span>
              <span className="min-w-0 break-words text-[12px] leading-snug text-ink">{f.title}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
