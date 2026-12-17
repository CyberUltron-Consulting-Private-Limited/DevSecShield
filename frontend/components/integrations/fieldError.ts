// Staging QA stg4 N7: an integration save the server refused ("url: 10.0.0.5 resolves to a private address; ...",
// "URL must start with https://") showed only as a toast, with the raw "url:" prefix. The refusal now also shows under
// the field it names, without the prefix; the toast keeps the same cleaned text. Pure, so it can be tested with tsx.

export interface FieldError {
  /** The form field the server named (its key as sent, e.g. "url", "api_token"), or null for the form as a whole. */
  field: string | null;
  /** The message without the "field:" prefix, first letter upper-case. */
  message: string;
}

const PREFIX = /^([A-Za-z][A-Za-z0-9_.]*):\s+([\s\S]+)$/;

function sentence(text: string): string {
  const t = text.trim();
  return t ? t[0].toUpperCase() + t.slice(1) : t;
}

/** The field a refusal names and its message. ``fields``: the form's own field keys; a prefix naming none of them (or
 * none at all) is a message for the whole form, kept as written. "URL must ..." names the url field. */
export function fieldErrorOf(detail: unknown, fields: readonly string[]): FieldError | null {
  if (typeof detail !== "string" || !detail.trim()) return null;
  const text = detail.trim();
  const match = PREFIX.exec(text);
  if (match) {
    const key = match[1].split(".").pop() ?? match[1];
    if (fields.includes(key)) return { field: key, message: sentence(match[2]) };
  }
  if (/^url\b/i.test(text) && fields.includes("url")) return { field: "url", message: sentence(text) };
  return { field: null, message: text };
}

/** The server's ``detail`` of an axios-style error, or null. */
export function detailOf(err: unknown): unknown {
  return (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail ?? null;
}
