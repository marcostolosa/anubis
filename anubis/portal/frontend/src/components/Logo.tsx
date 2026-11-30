export function Logo({ compact = false }: { compact?: boolean }) {
  // Wordmark 4NUB15 nas cores da logo: "4" e "15" vermelhos, "NUB" claro.
  // `compact`: versao empilhada para a sidebar recolhida (rail estreito), mantendo
  // o nome e as cores da marca visiveis mesmo com o painel contraido.
  if (compact) {
    return (
      <span
        className="flex flex-col items-center font-sans font-semibold leading-none tracking-tight text-ink"
        aria-label="4NUB15"
        title="4NUB15"
      >
        <span className="text-[13px]">
          <span className="text-gold">4</span>NUB
        </span>
        <span className="text-[13px] text-gold">15</span>
      </span>
    );
  }
  return (
    <span className="font-sans text-[17px] font-semibold tracking-tight text-ink">
      <span className="text-gold">4</span>NUB<span className="text-gold">15</span>
    </span>
  );
}
