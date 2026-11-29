/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        base: "#0a0e14",
        surface: {
          DEFAULT: "#10151d",
          raised: "#161c26",
          overlay: "#1c2432",
          inset: "#0c1119",
        },
        line: {
          DEFAULT: "rgba(255,255,255,0.08)",
          strong: "rgba(255,255,255,0.14)",
          faint: "rgba(255,255,255,0.05)",
        },
        ink: {
          DEFAULT: "#e6edf3",
          muted: "#93a1b0",
          faint: "#5c6b7a",
        },
        // Accent da marca 4NUB15: vermelho da logo, porem mais suave/dessaturado para
        // o olho em tema escuro (mantido no token "gold" para nao renomear os usos).
        gold: {
          DEFAULT: "#da605b",
          bright: "#e9847f",
          deep: "#8e3b37",
        },
        cyan: {
          DEFAULT: "#38bdf8",
          deep: "#1f8fc4",
        },
        sev: {
          critical: "#f0476a",
          high: "#ff8a3d",
          medium: "#e8c14a",
          low: "#5fa8d3",
          info: "#64748b",
        },
        ok: "#37d399",
      },
      fontFamily: {
        sans: ["Space Grotesk", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "monospace"],
      },
      borderRadius: {
        DEFAULT: "6px",
        md: "8px",
        lg: "12px",
      },
      boxShadow: {
        panel: "0 1px 0 rgba(255,255,255,0.03) inset, 0 8px 30px -12px rgba(0,0,0,0.6)",
        glow: "0 0 0 1px rgba(218,96,91,0.3), 0 0 28px -6px rgba(218,96,91,0.4)",
        cyan: "0 0 0 1px rgba(56,189,248,0.3), 0 0 28px -8px rgba(56,189,248,0.4)",
      },
      keyframes: {
        "pulse-soft": {
          "0%, 100%": { opacity: "1" },
          "50%": { opacity: "0.45" },
        },
        "fade-up": {
          from: { opacity: "0", transform: "translateY(6px)" },
          to: { opacity: "1", transform: "translateY(0)" },
        },
        sweep: {
          from: { transform: "translateX(-100%)" },
          to: { transform: "translateX(100%)" },
        },
      },
      animation: {
        "pulse-soft": "pulse-soft 1.8s ease-in-out infinite",
        "fade-up": "fade-up 0.4s cubic-bezier(0.23,1,0.32,1) both",
        sweep: "sweep 1.6s linear infinite",
      },
    },
  },
  plugins: [],
};
