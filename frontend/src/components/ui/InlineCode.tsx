/** Render text where `backticked` segments become <code>. Pure text rendering, no HTML parsing. */
export function splitInlineCode(text: string): Array<{ code: boolean; text: string }> {
  const parts = text.split("`");
  // An unmatched trailing backtick leaves an odd segment count; treat the tail as plain text.
  const balanced = parts.length % 2 === 1;
  return parts
    .map((t, i) => ({ code: balanced ? i % 2 === 1 : i % 2 === 1 && i < parts.length - 1, text: t }))
    .filter((p) => p.text !== "");
}

export function InlineCode({ text }: { text: string }) {
  return (
    <>
      {splitInlineCode(text).map((p, i) =>
        p.code ? (
          <code key={i} className="rounded bg-slate-100 px-1 py-0.5 font-mono text-[0.85em] text-slate-800">
            {p.text}
          </code>
        ) : (
          <span key={i}>{p.text}</span>
        ),
      )}
    </>
  );
}
