// A CBOM Sources source's name (staging QA round 4 R3-08; PR #558 review M2 / M3): letters of any script (a Hindi or
// Tamil team name) with the same safety as before. The backend's rule, ``backend/utilities/cbom_sources/common.py``
// ``source_name``, step for step; ``contracts/cbom/source_names.json`` pins the constants and the cases both decide:
// * 1-64 characters (NFC), and the lower-case form at most 64 too ("İ" lowers to two; the column is VARCHAR(64));
// * the first a letter or a decimal digit, the others letters, combining marks (at most 4 on one base), decimal
//   digits, space, dot, dash or underscore;
// * no default-ignorable character (variation selectors, fillers, bidi controls ...), except ZWJ / ZWNJ between two
//   letters or marks of a script that spells with them (Arabic, Persian, the Indic scripts ...);
// * at least one visible letter or digit.
// Scan node and segment names keep the ASCII rule (they are network scope keys).

export const SOURCE_NAME_MAX = 64;
export const SOURCE_NAME_MARKS = 4;
export const SOURCE_NAME_ERROR =
  "Use 1-64 letters (any script: Latin, Devanagari, Tamil ...), digits, spaces, dots, dashes or underscores, starting with a letter or digit.";

/** Unicode Default_Ignorable_Code_Point ranges (the backend's ``_DEFAULT_IGNORABLE``). */
export const DEFAULT_IGNORABLE: ReadonlyArray<readonly [number, number]> = [
  [0x00ad, 0x00ad], [0x034f, 0x034f], [0x061c, 0x061c], [0x115f, 0x1160], [0x17b4, 0x17b5], [0x180b, 0x180f],
  [0x200b, 0x200f], [0x202a, 0x202e], [0x2060, 0x206f], [0x3164, 0x3164], [0xfe00, 0xfe0f], [0xfeff, 0xfeff],
  [0xffa0, 0xffa0], [0xfff0, 0xfff8], [0x1bca0, 0x1bca3], [0x1d173, 0x1d17a], [0xe0000, 0xe0fff],
];
/** The scripts whose spelling uses ZWJ / ZWNJ (the backend's ``_JOINER_SCRIPTS``). */
export const JOINER_SCRIPTS: ReadonlyArray<readonly [number, number]> = [
  [0x0600, 0x07ff], [0x0860, 0x08ff], [0x0900, 0x0dff], [0x0f00, 0x0fff], [0x1000, 0x109f], [0x1780, 0x18af],
  [0x1cd0, 0x1cff], [0xa8e0, 0xa8ff], [0xa980, 0xa9df], [0xaa60, 0xaa7f], [0xfb50, 0xfdff], [0xfe70, 0xfefe],
  [0x10a00, 0x10a5f], [0x11000, 0x1147f],
];

const LETTER = /^\p{L}$/u;
const MARK = /^\p{M}$/u;
const DIGIT = /^\p{Nd}$/u;
const PUNCT = new Set([" ", ".", "_", "-"]);
const JOINERS = new Set(["‌", "‍"]);

function inRanges(ranges: ReadonlyArray<readonly [number, number]>, ch: string): boolean {
  const code = ch.codePointAt(0)!;
  return ranges.some(([lo, hi]) => lo <= code && code <= hi);
}

export function isSourceName(value: string): boolean {
  const text = value.normalize("NFC");
  const chars = Array.from(text);
  if (chars.length < 1 || chars.length > SOURCE_NAME_MAX) return false;
  if (Array.from(text.toLowerCase()).length > SOURCE_NAME_MAX) return false;
  const letterOrMark = (ch: string | undefined) => ch !== undefined && (LETTER.test(ch) || MARK.test(ch));
  let visible = 0;
  let marks = 0;
  for (let i = 0; i < chars.length; i += 1) {
    const ch = chars[i];
    if (JOINERS.has(ch)) {
      const before = chars[i - 1];
      const after = chars[i + 1];
      if (!(i > 0 && i < chars.length - 1 && letterOrMark(before) && letterOrMark(after)
            && inRanges(JOINER_SCRIPTS, before) && inRanges(JOINER_SCRIPTS, after))) return false;
      continue;
    }
    if (inRanges(DEFAULT_IGNORABLE, ch)) return false;
    const ok = i === 0 ? LETTER.test(ch) || DIGIT.test(ch) : LETTER.test(ch) || MARK.test(ch) || DIGIT.test(ch) || PUNCT.has(ch);
    if (!ok) return false;
    marks = MARK.test(ch) ? marks + 1 : 0;
    if (marks > SOURCE_NAME_MARKS) return false;
    if (LETTER.test(ch) || DIGIT.test(ch)) visible += 1;
  }
  return visible > 0;
}
