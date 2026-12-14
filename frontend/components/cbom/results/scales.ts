// The run page's scales in words (staging QA round 4 N4-03 / N4-05): one finding shows an impact (its severity today),
// a 0-10 risk score (the findings list's), a quantum risk grade (Q-grade: how urgently it must migrate) and, when it is
// a top risk, a priority (the posture's ranking). Each one says what it is where two of them stand together; the run
// PDF prints the same priority formula (backend/utilities/pdf/cbom_run_pdf.py PRIORITY_FORMULA).

/** The top risks' priority, with its formula: a ranking, never the asset's 0-10 risk score. */
export const PRIORITY_FORMULA =
  "Priority = impact weight (Critical 10, High 7, Medium 4, Low 1) × business criticality (0.5 to 2) × internet exposure (1.5 internet-facing, else 1), from the run posture: it ranks the top risks. It is not the asset's 0-10 risk score that the findings list shows.";

/** Where a Q-grade and an impact appear together: the two scales measure different things. */
export const TWO_SCALES_NOTE =
  "Two scales: Impact (Critical to Low) is the finding's severity today; Quantum risk (Q1 Critical to Q4 Low, Q0 Unknown) is how urgently the asset must move to post-quantum cryptography (Mosca X + Y > Z and exposure). A Medium finding can be Q1 Critical.";

/** The note is shown only where both scales are on screen. */
export function showsBothScales(impactShown: boolean, gradeShown: boolean): boolean {
  return impactShown && gradeShown;
}
