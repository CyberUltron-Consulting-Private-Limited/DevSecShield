/**
 * One rounding rule for a fraction shown as a whole percentage, on the page and in the PDF (staging QA round 4 q2
 * m4-1: a coverage of 0.625 read 63% on the page and 62% in the PDF). Round half up, on the fraction's shortest
 * decimal form, as the backend's `utilities/pdf/percent.py` `pct_half_up` does: 0.625 -> 63, 0.285 -> 29.
 */
export function percentHalfUp(fraction: number): number {
  if (!Number.isFinite(fraction)) return 0;
  // 0.285 * 100 is 28.499999999999996 in binary floating point; 12 significant digits give back 28.5
  const scaled = Number((fraction * 100).toPrecision(12));
  return Math.sign(scaled) * Math.floor(Math.abs(scaled) + 0.5);
}

/** `percentHalfUp` as text ("63%"), or "n/a" without a value. */
export function percentText(fraction: number | null | undefined): string {
  return fraction == null ? "n/a" : `${percentHalfUp(fraction)}%`;
}
