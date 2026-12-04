// PR #548 review m2: one click id per LOGICAL attempt of "Raise test ticket". The server raises at most one ticket per
// click id and, when a click's outcome was unknown ("uncertain": a lost answer, a timeout, a 5xx, a 429), looks the
// ticket up first when the SAME click id comes again. So a re-click after an unknown outcome must re-send that id;
// after a final answer (created, or failed) the next click is a new attempt with a new id.

/** Whether the next click re-sends the current click id: true after an unknown outcome. ``answer``: the API's answer
 * (``status``), when one came; ``httpStatus``: the error's status when the request failed. */
export function keepClickId(answer: { status?: string | null } | null, httpStatus?: number | null): boolean {
  if (answer) return answer.status === "uncertain";
  // no answer at all (network error), a 5xx, or 409 (this click is still in flight): the outcome is unknown
  return httpStatus == null || httpStatus >= 500 || httpStatus === 409;
}

/** The click id to send: the kept one, else a new one. */
export function clickIdFor(kept: string | null, make: () => string): string {
  return kept ?? make();
}
