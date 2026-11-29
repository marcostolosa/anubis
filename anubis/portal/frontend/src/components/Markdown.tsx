import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

/**
 * Renderiza Markdown dos agentes de forma organizada e legivel no tema dark.
 * Usado no console (fala/raciocinio/notas) e nos findings. Estilo compacto.
 */
export function Markdown({ text }: { text: string }) {
  return (
    <div className="md-body text-[12.5px] leading-relaxed text-ink">
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        components={{
          h1: ({ children }) => (
            <h4 className="mb-1 mt-2 text-sm font-semibold text-ink first:mt-0">{children}</h4>
          ),
          h2: ({ children }) => (
            <h4 className="mb-1 mt-2 text-sm font-semibold text-ink first:mt-0">{children}</h4>
          ),
          h3: ({ children }) => (
            <h5 className="mb-1 mt-2 text-[13px] font-semibold text-ink first:mt-0">{children}</h5>
          ),
          p: ({ children }) => <p className="my-1.5 first:mt-0 last:mb-0">{children}</p>,
          ul: ({ children }) => (
            <ul className="my-1.5 list-disc space-y-0.5 pl-4 marker:text-ink-faint">{children}</ul>
          ),
          ol: ({ children }) => (
            <ol className="my-1.5 list-decimal space-y-0.5 pl-4 marker:text-ink-faint">{children}</ol>
          ),
          li: ({ children }) => <li className="pl-0.5">{children}</li>,
          a: ({ children, href }) => (
            <a href={href} target="_blank" rel="noreferrer" className="text-cyan hover:underline">
              {children}
            </a>
          ),
          strong: ({ children }) => <strong className="font-semibold text-ink">{children}</strong>,
          em: ({ children }) => <em className="italic text-ink-muted">{children}</em>,
          blockquote: ({ children }) => (
            <blockquote className="my-1.5 border-l-2 border-gold/40 pl-3 text-ink-muted">
              {children}
            </blockquote>
          ),
          code: ({ children, className }) => {
            const block = (className ?? "").includes("language-");
            if (block) {
              return (
                <code className="block overflow-x-auto whitespace-pre rounded-md border border-line/60 bg-base/70 p-2.5 font-mono text-[11.5px] text-emerald-300">
                  {children}
                </code>
              );
            }
            return (
              <code className="rounded bg-surface-inset px-1 py-0.5 font-mono text-[11.5px] text-gold-bright">
                {children}
              </code>
            );
          },
          pre: ({ children }) => <pre className="my-1.5 overflow-x-auto">{children}</pre>,
          table: ({ children }) => (
            <div className="my-1.5 overflow-x-auto">
              <table className="w-full border-collapse text-[11.5px]">{children}</table>
            </div>
          ),
          th: ({ children }) => (
            <th className="border border-line bg-surface-inset px-2 py-1 text-left font-semibold text-ink">
              {children}
            </th>
          ),
          td: ({ children }) => (
            <td className="border border-line px-2 py-1 text-ink-muted">{children}</td>
          ),
          hr: () => <hr className="my-2 border-line" />,
        }}
      >
        {text}
      </ReactMarkdown>
    </div>
  );
}
