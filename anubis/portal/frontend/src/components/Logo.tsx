export function Logo({ compact = false }: { compact?: boolean }) {
  return (
    <span className="inline-flex items-center gap-2.5">
      <span className="relative inline-grid h-8 w-8 place-items-center">
        <svg viewBox="0 0 256 256" className="h-8 w-8" aria-hidden="true">
          <defs>
            <linearGradient id="lg-gold" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0" stopColor="#f0c04a" />
              <stop offset="1" stopColor="#9c7312" />
            </linearGradient>
          </defs>
          <path
            d="M128 10 222 44v68c0 60-38 105-94 131-56-26-94-71-94-131V44L128 10Z"
            fill="#0c1119"
            stroke="rgba(56,189,248,0.5)"
            strokeWidth="3"
          />
          <path
            d="m92 92-18-44 44 34h20l44-34-18 44c10 11 15 25 15 41 0 28-18 51-44 63v18h-30v-18c-26-12-44-35-44-63 0-16 5-30 15-41Z"
            fill="url(#lg-gold)"
          />
          <circle cx="110" cy="120" r="5" fill="#0c1119" />
          <circle cx="146" cy="120" r="5" fill="#0c1119" />
        </svg>
      </span>
      {!compact && (
        <span className="font-sans text-[17px] font-semibold tracking-tight text-ink">
          4NUB<span className="text-gold">15</span>
        </span>
      )}
    </span>
  );
}
