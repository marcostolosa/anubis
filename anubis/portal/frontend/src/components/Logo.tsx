export function Logo({ compact = false }: { compact?: boolean }) {
  // Wordmark 4NUB15 nas cores da logo: "4" e "15" vermelhos, "NUB" claro.
  // `compact`: mesma wordmark, so menor e em UMA linha (whitespace-nowrap) para o rail
  // estreito da sidebar recolhida. Nunca empilha nem quebra: a marca fica INTEIRA.
  if (compact) {
    return (
      <span
        className="whitespace-nowrap font-sans text-[14px] font-semibold tracking-tight text-ink"
        aria-label="4NUB15"
        title="4NUB15"
      >
        <span className="text-gold">4</span>NUB<span className="text-gold">15</span>
      </span>
    );
  }
  return (
    <span className="font-sans text-[17px] font-semibold tracking-tight text-ink">
      <span className="text-gold">4</span>NUB<span className="text-gold">15</span>
    </span>
  );
}
