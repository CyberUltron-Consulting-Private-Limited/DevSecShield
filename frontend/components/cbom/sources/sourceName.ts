// A CBOM Sources source's name (staging QA round 4 R3-08): letters of any script (a Hindi or Tamil team name), with
// the same safety as before. The backend's rule, ``backend/utilities/cbom_sources/common.py`` ``source_name``:
// 1-64 characters (NFC), the first a letter or a decimal digit, the others letters, their combining marks (vowel
// signs, viramas), decimal digits, space, dot, dash or underscore, and a zero-width (non-)joiner only right after a
// letter or a mark (never last). Scan node and segment names keep the ASCII rule (they are network scope keys).

export const SOURCE_NAME_MAX = 64;
export const SOURCE_NAME_ERROR =
  "Use 1-64 letters (any script: Latin, Devanagari, Tamil ...), digits, spaces, dots, dashes or underscores, starting with a letter or digit.";

const FIRST = /^[\p{L}\p{Nd}]$/u;
const REST = /^[\p{L}\p{M}\p{Nd} ._-]$/u;
const LETTER_OR_MARK = /^[\p{L}\p{M}]$/u;
const JOINERS = new Set(["‌", "‍"]);

export function isSourceName(value: string): boolean {
  const chars = Array.from(value.normalize("NFC"));
  if (chars.length < 1 || chars.length > SOURCE_NAME_MAX || JOINERS.has(chars[chars.length - 1])) return false;
  return chars.every((ch, i) => {
    if (i === 0) return FIRST.test(ch);
    if (JOINERS.has(ch)) return LETTER_OR_MARK.test(chars[i - 1]);
    return REST.test(ch);
  });
}
