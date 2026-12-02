# Report fonts (Noto Sans, Noto Sans Devanagari)

Used by `backend/utilities/pdf/report_fonts.py` for the text a user types into a PDF export (the "Prepared for"
name and the custom title) when it is not Windows-1252: Latin Extended, Greek, Cyrillic (Noto Sans) and Devanagari
for Hindi and Marathi (Noto Sans Devanagari, shaped with HarfBuzz through `uharfbuzz`). Text that is Windows-1252 keeps
Helvetica, so those reports are unchanged byte for byte. ReportLab embeds only the glyphs a PDF uses (a subset).

| File | Version | SHA-256 |
|---|---|---|
| `NotoSans-Regular.ttf` | 2.015 | `f3961a9cde016d41a4879aecda1474d3a36d6bf54fa0e4643de029cc2248b0e8` |
| `NotoSans-Bold.ttf` | 2.015 | `87cb2d84472a7d66da659ee47b6cdb9552326e8c128245231f191b6ac72529d9` |
| `NotoSansDevanagari-Regular.ttf` | 2.007 | `9c7d935139ea6a1e6ad9dbac4f6d27ece1e04bca8123c8888d00a0f9df4724cd` |
| `NotoSansDevanagari-Bold.ttf` | 2.007 | `ff2f76a23aad41e0608c2d7dbc4bacd247ff3bec78f0ec2a8fb106b561636e58` |

Source: the Noto project's release repository, <https://github.com/notofonts/notofonts.github.io> at commit
`c6f674cf56243b4c0b650134a9020e047eab702e` (2026-11-22), the **unhinted** TrueType builds
(`fonts/NotoSans/unhinted/ttf/` and `fonts/NotoSansDevanagari/unhinted/ttf/`; unhinted, because hinting does nothing in
a PDF and its tables would be copied into every embedded subset). The fonts are built from
<https://github.com/notofonts/latin-greek-cyrillic> and <https://github.com/notofonts/devanagari>.

License: SIL Open Font License 1.1, copied verbatim from those two repositories as `OFL-NotoSans.txt` and
`OFL-NotoSansDevanagari.txt`. The OFL allows bundling and embedding the fonts in documents; the files are unmodified
and keep their names.

`glyph_text.json` is generated from the font files by `backend/scripts/pdf_font_glyph_text.py` (its docstring has the
command): the text each glyph that no character maps to (a conjunct, a matra with its anusvara, a ligature) stands for.
Where a cluster's glyphs do not spell what was typed (a reordered ि, a reph folded into an i-matra), `report_fonts`
maps that cluster to its typed text at build time, so a shaped word copies and searches exactly as typed. Regenerate
the table whenever a font file changes.

## Body text: the other Indian scripts and CJK

Every Paragraph of every report goes through `report_fonts.localize_paragraph` (installed by `report_branding`): a
run of characters the paragraph's font cannot draw (Helvetica and Courier draw Windows-1252 only) is drawn in the
face of its script, shaped with HarfBuzz, with the same ToUnicode and `/ActualText` handling as above. These faces are
registered the first time a report needs them:

| File | Version | SHA-256 |
|---|---|---|
| `NotoSansBengali-Regular.ttf` | 3.011 | `5dceda02816fece18ea6796f474f5d3170f1d862f21b1e809cdc94b1caa4b6ec` |
| `NotoSansBengali-Bold.ttf` | 3.011 | `2fe8d779e0f19576d1fc11e39f9154b4326a17b693215017dd1f5a8898c3f2c3` |
| `NotoSansGujarati-Regular.ttf` | 2.106 | `18727143b8eadade0a59dca80959ef784bf8d55e07285d1b4096594dbf829f0a` |
| `NotoSansGujarati-Bold.ttf` | 2.106 | `3ce0cf6e1d0bfe2ef5823772eeb2f25da28ec0c2c1d99c0fce529025723e61a1` |
| `NotoSansGurmukhi-Regular.ttf` | 2.004 | `2454c944fda799d2861f11c03e492c453e33083dd1e8d99bd6baac8de71ad0f0` |
| `NotoSansGurmukhi-Bold.ttf` | 2.004 | `d16804da302ecb2a7defe0502e65136870445fd88f9fddaef60b68d5f1ee7386` |
| `NotoSansKannada-Regular.ttf` | 2.006 | `2870274619c2a4abe5d6b11fcb7c4a372eba765b6b7881d459b0eb0a609a68eb` |
| `NotoSansKannada-Bold.ttf` | 2.006 | `e989c72f6fec5a0b3366af5f90e3ce8b2b8a350fc5286c6374f0353937e513f5` |
| `NotoSansMalayalam-Regular.ttf` | 2.104 | `cc39bb1f7d63b582a2aec1abf2469a43b805a3523a27e0a0eee8cd32702541d5` |
| `NotoSansMalayalam-Bold.ttf` | 2.104 | `165d635d82b0eb0a04275b92b9334c1ece679b99f263727c24c7c92ebcab51e9` |
| `NotoSansOriya-Regular.ttf` | 2.007 | `a16645d056017927406546aa78e4ce15e782fd8783467267b75450453d007415` |
| `NotoSansOriya-Bold.ttf` | 2.007 | `1c575e8aba40d6baf200e8abac534e9517f431d38cc8131715643037eec149da` |
| `NotoSansTamil-Regular.ttf` | 2.004 | `6634d9cc97a726e670df41281dd32b167a6b9b71f2036e19671ff08fdde0c292` |
| `NotoSansTamil-Bold.ttf` | 2.004 | `04a472e49fa83b387976756554fe179de631a950d79f652ebba14a39a44f5d71` |
| `NotoSansTelugu-Regular.ttf` | 2.005 | `dcb86a5da09365a2d73d725e429403dca988e6d50c1b1d564579a25dbc18bd29` |
| `NotoSansTelugu-Bold.ttf` | 2.005 | `44393b05a863057cc2cbfe86623fc20b906b00cf19a2ae9304cdd0f3608889db` |
| `NotoSansSC-Regular.ttf` | 2.004 | `aa144d8d516f4779f2f035a8e65a5191b9f0123d10b0469d31bf96b425197038` |

The Indian-script fonts come from the same release repository and commit as above (the unhinted TrueType builds under
`fonts/NotoSans<Script>/unhinted/ttf/`), unmodified; their licences (`OFL-NotoSans<Script>.txt`) are copied verbatim
from each font's source repository (<https://github.com/notofonts/bengali>, `gujarati`, `gurmukhi`, `kannada`,
`malayalam`, `oriya`, `tamil`, `telugu`).

`NotoSansSC-Regular.ttf` (Chinese Han, Japanese kana and kanji, CJK punctuation and full-width forms) is the static
weight-400 instance of `NotoSansSC[wght].ttf` from <https://github.com/google/fonts> (`ofl/notosanssc/`, `main` at
`3be84ecb1cb6f259e6766badc72d86fcb28f5232`; variable font SHA-256
`a3041811a78c361b1de50f953c805e0244951c21c5bd412f7232ef0d899af0da`), made with
`fonttools varLib.instancer NotoSansSC[wght].ttf wght=400 --static --update-name-table` (fontTools 4.69.1; the name table then reads "Noto Sans SC" / "Regular" / `NotoSansSC-Regular`, not the variable font's default "Thin" instance names). The Noto CJK fonts are
published only as CFF/OpenType or variable TrueType; ReportLab embeds static TrueType only, hence the instance. It
is 10.6 MB in the repository and in the image, but only the glyphs a PDF uses are embedded (a few KB per report).
The OFL allows modified versions; this font's Reserved Font Name is "Source", which the instance does not use.
`OFL-NotoSansSC.txt` is copied verbatim from `ofl/notosanssc/OFL.txt` there. There is no bold CJK face: a bold CJK run
is drawn in the regular weight. Hangul is not in this font (Korean text stays as before). Japanese is drawn with
this font's glyphs: kana are Japanese, but a kanji whose Japanese form differs from the Simplified Chinese one
(Han unification: 直, 骨, 角...) shows the Chinese form. A Japanese face (Noto Sans JP) or language-tagged
`locl` shaping would be needed for those.

Measured with poppler (`pdftotext`) on every consonant with every vowel sign and the virama conjuncts of the first
twelve consonants with every consonant, in each of the eight scripts (10,486 forms) and Devanagari (2,808): every form
extracts exactly as typed (`tests/test_pdf_body_scripts.py`). Sample sentences in all nine scripts and Chinese/Japanese
also copy exactly in pypdf once the U+200D described below is dropped (measured, not asserted).

## How shaped text copies, by PDF reader (known limits)

Each shaped run is drawn twice over for text extraction: the glyph codes carry a ToUnicode text (what pypdf,
pdfminer and pdf.js read) and the whole run is wrapped in `/ActualText` with the typed text (what poppler, PDFium and
MuPDF read). Checked with poppler (`pdftotext`), PDFium (`pypdfium2`), pypdf, MuPDF (PyMuPDF `get_text`), pdfminer
and pdf.js on 79 Hindi, Marathi, Vietnamese, Greek and Cyrillic test strings, each as a name and a title:

- poppler, PDFium: every string copies exactly as typed, code point for code point. A letter the font draws as its
  canonical equivalent (क़ ड़ फ़ … typed as consonant + nukta but drawn with the precomposed glyph, ऴ, ị ọ ụ ẹ drawn
  as base + U+0323) keeps the glyph's own ToUnicode text but its run's `/ActualText` still carries the typed text, so
  a byte-exact search (PDFium's own find, grep on copied text) matches `बड़ा`, `फ़ोन`, `Thị`.
- pdf.js: exact, except for a space it inserts by glyph position inside a few words with a half form or a conjunct
  (`स्टेट` as `स् टेट`, `प्रदेश` as `प्र देश`).
- pypdf: exact up to canonical equivalence (it reads ToUnicode only, so `फ़` can come out precomposed and `ị`
  decomposed) and once the U+200D described next is dropped. A syllable drawn with more glyphs than it has letters
  (the font draws ई as इ plus a reph-like mark and ऐ as ए plus a vowel sign) gives its typed text to the first glyph
  and U+200D (zero width joiner, invisible) to each extra glyph, so a copied ई can carry a trailing or inner U+200D. A joiner the user typed
  right after ई/ऐ goes on the last glyph, so no glyph's text ends in one (pdf.js drops such a text).
- pdfminer: same U+200D as pypdf, plus spaces it inserts by glyph position (`कृष्ण` as `कृ ष्ण`, `Thị` as `Thi ̣`).
- MuPDF: a run that holds such a syllable, or a nukta letter drawn precomposed, can repeat its tail (`सड़क` as
  `सड़कक`): `ईमेल` copies as `ईमेलमेल`, `ऐप ऐसा` as `ऐप ऐसासा`.
  MuPDF matches the `/ActualText` against the glyph text from both ends and, when the two differ in the middle, keeps
  some glyph text as well. Spans that cover only the rewritten syllables avoid that in MuPDF but put spaces inside
  words in poppler and PDFium, and nested spans duplicate text in poppler, PDFium and MuPDF, so the whole-run span,
  which is exact in poppler and PDFium, is kept and this MuPDF repeat is a known limit. The same happens around a
  letter the font draws decomposed (ị ọ ụ ẹ, ṃ ṅ ṣ, ऴ: `Nguyễn Thị Minh` as `Nguyễn Th ị M Minh`), and MuPDF can
  break a line inside such a word (`ज़रू` / `री`). MuPDF also splits `क़िला` as `क़ि ला` in one of the two layouts.

Where readers disagree, exactness in poppler and PDFium wins (Chrome, Edge and most desktop viewers use PDFium or
poppler; review 6014645102): the tests assert those two code point for code point, pypdf up to canonical equivalence
and the U+200D above, and the others are measured, not asserted.
