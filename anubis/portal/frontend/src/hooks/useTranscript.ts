import { useEffect, useRef, useState } from "react";

import { api } from "../api";
import type { TranscriptEvent } from "../types";

/**
 * Polling resiliente do transcript de um run (O-008): acumula os eventos novos a
 * partir do cursor, nao perde o ja carregado numa falha transitoria e reagenda com
 * backoff. Centralizado aqui para o console E o chat consumirem o MESMO stream (uma
 * so chamada de rede), em vez de cada componente puxar o transcript por conta.
 */
export function useTranscript(
  scanId: string,
  live: boolean,
): { events: TranscriptEvent[]; stale: boolean } {
  const [events, setEvents] = useState<TranscriptEvent[]>([]);
  const [stale, setStale] = useState(false);
  const cursorRef = useRef(0);

  // Reinicia o acumulado so ao TROCAR de run (nao quando o live muda).
  useEffect(() => {
    cursorRef.current = 0;
    setEvents([]);
  }, [scanId]);

  useEffect(() => {
    let active = true;
    let timer = 0;
    let delay = 1200;
    async function tick() {
      try {
        const { events: fresh, cursor } = await api.getTranscript(scanId, cursorRef.current);
        if (!active) return;
        if (fresh.length) {
          cursorRef.current = cursor;
          setEvents((prev) => [...prev, ...fresh]);
        }
        setStale(false);
        delay = 1200;
      } catch {
        if (active) {
          setStale(true);
          delay = Math.min(delay * 2, 15000);
        }
      }
      if (active && live) timer = window.setTimeout(tick, delay);
    }
    void tick();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [scanId, live]);

  return { events, stale };
}
