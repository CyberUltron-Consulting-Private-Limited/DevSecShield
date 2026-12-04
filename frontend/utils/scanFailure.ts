/**
 * Why a scan failed, in the words the server stored. The worker's failure reason is written to the scan's `info`
 * (`{ error: "<first line>" }`, backend/utilities/celery/celery_connection.py); the scan sidebars read
 * `scan_metadata.error_message`, which nothing writes, so every failed scan only said "The scan failed." (lab UI run
 * u2, round 5). A failed scan cannot be started again: "Run again" (utils/scanRerun.ts) starts a new one with its settings.
 */
/** The worker's failure reason (`info.error`, else `scan_metadata.error_message`), or null. */
export function scanFailureReason(data: unknown): string | null {
  const record = data && typeof data === "object" ? (data as Record<string, unknown>) : {};
  let info = record.info;
  if (typeof info === "string") {
    try {
      info = JSON.parse(info);
    } catch {
      info = null;
    }
  }
  const fromInfo = info && typeof info === "object" ? (info as Record<string, unknown>).error : undefined;
  const meta = record.scan_metadata;
  const fromMeta = meta && typeof meta === "object" ? (meta as Record<string, unknown>).error_message : undefined;
  const reason = [fromInfo, fromMeta].find((v): v is string => typeof v === "string" && v.trim() !== "");
  return reason ? reason.trim() : null;
}

/** Failures the input itself causes (QA staging round 4, q3 N6): the same file or archive fails the same way every
 * time, so "Run again" with the same settings would only charge again. */
const SAME_INPUT_FAILS = [
  /too large to import/i,
  /not a cyclonedx/i,
  /not valid json/i,
  /not a readable zip/i,
  /zip bomb|suspicious compression/i,
  /path traversal/i,
  /too many files/i,
  /uncompressed size exceeds/i,
];

export function failsTheSameWayAgain(data: unknown): boolean {
  const reason = scanFailureReason(data);
  return !!reason && SAME_INPUT_FAILS.some((re) => re.test(reason));
}

export function scanFailureMessage(data: unknown, options: { rerunnable?: boolean } = {}): string {
  const reason = scanFailureReason(data);
  const head = reason ? `The scan failed: ${reason.replace(/[.\s]+$/, "")}.` : "The scan failed.";
  if (options.rerunnable === false) return `${head} Change the input and start a new scan.`;
  return `${head} Use Run again to start it as a new scan with the same settings.`;
}
