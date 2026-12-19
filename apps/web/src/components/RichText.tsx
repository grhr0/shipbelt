import { Fragment } from "react";
import { sanitize } from "@shipbelt/core";

/**
 * Plain text where `backticks` mark code, as in the shared report texts. The texts quote
 * names from the project (tables, variables), so they are cleaned of control and
 * direction-changing characters first.
 */
export function RichText({ text }: { text: string }) {
  const parts = sanitize(text).split(/(`[^`\n]+`)/g);
  return (
    <>
      {parts.map((part, i) =>
        part.length > 2 && part.startsWith("`") && part.endsWith("`") ? (
          <code key={i} className="inline-code">
            {part.slice(1, -1)}
          </code>
        ) : (
          <Fragment key={i}>{part}</Fragment>
        ),
      )}
    </>
  );
}
