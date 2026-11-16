/**
 * (i) tip text of the "cbsrc-run" area (ids: cbsrc.rr.*), loaded on demand by
 * content/infotips/load.ts. The label of each tip is in content/infotips/labels.ts; the rules for the text are in
 * content/infotips/index.ts (checked by content/infotips.test.ts).
 */
import type { TipAreaText } from "../types";

const TEXT = {
  // ────────────────────────────────────────────────────────────── CBOM Sources: Review & Run (components/cbom/sources/ReviewRunTab.tsx)
  // src: frontend/components/cbom/sources/ReviewRunTab.tsx:231-307,317, frontend/components/cbom/sources/ReviewRunTab.tsx:317 — one row per source group
  "cbsrc.rr.coverage": {
    what: "Every kind of source and what a run would collect from it: how much is in scope, what reaches it (scan nodes, ZeroShield's cloud or questionnaires), failed tests, the credits it costs per run and whether it is ready.",
    why: "Shows at a glance which parts of the estate the next run covers and which it leaves out.",
    example: "Servers · 3 sources, 612 targets · node-dc1 · No failed tests · 122.40 (0.2 per target) · Ready.",
  },
  // src: frontend/components/cbom/sources/ReviewRunTab.tsx:323 — the source group
  "cbsrc.rr.col.source": {
    what: "The group of sources: servers, Kubernetes, databases, cloud, network, identity, evidence or code scans.",
    why: "A run is started per group with the boxes under Start a scan.",
    example: "Databases.",
  },
  // src: frontend/components/cbom/sources/ReviewRunTab.tsx:324 — what the group covers
  "cbsrc.rr.col.in_scope": {
    what: "How much of the group a run would cover: sources, targets, accounts or areas.",
    why: "Zero in scope means the group adds nothing to the CBOM yet.",
    example: "2 sources, 4 databases.",
  },
  // src: frontend/components/cbom/sources/ReviewRunTab.tsx:325 — scan nodes or ZeroShield's cloud
  "cbsrc.rr.col.through": {
    what: "What does the collecting: the scan nodes for in-network sources, or ZeroShield's cloud for cloud accounts, CT logs and identity providers.",
    why: "An offline node here means that group's jobs wait.",
    example: "node-dc1, node-dr1.",
  },
  // src: frontend/components/cbom/sources/ReviewRunTab.tsx:239, frontend/components/cbom/sources/ReviewRunTab.tsx:263, frontend/components/cbom/sources/ReviewRunTab.tsx:307 — estimated credits per run for the group
  "cbsrc.rr.col.credits": {
    what: "The credits one run of this group is estimated to charge; code scans are charged per scan and evidence costs nothing.",
    why: "Credits come off the team balance when the run starts and are refunded for jobs that fail or expire.",
    example: "4.00 for one AWS account (4 credits per account per run).",
  },
  // src: frontend/components/cbom/sources/ReviewRunTab.tsx:326 — ready, needs attention or not set up
  "cbsrc.rr.col.status": {
    what: "Ready, a count of issues to fix (for example an offline node or a failed test), Not configured, or for evidence the number of gaps.",
    why: "Groups that are not ready are skipped and listed below with the fix.",
    example: "1 issue: a source has a failed connection test.",
  },
  // src: frontend/components/cbom/sources/ReviewRunTab.tsx:357 — sources the plan would skip
  "cbsrc.rr.skipped": {
    what: "Sources the next run would skip, each with the reason: an offline or missing node, a failed or missing test, a missing credential, or a closed scan window.",
    why: "A skipped source is a gap in the CBOM; fixing it before starting saves a second run.",
    example: "dc-mumbai-windows: the connection test failed (Login failed).",
  },
  // src: frontend/components/cbom/sources/ReviewRunTab.tsx:393-404 — jobs, run record, proof trail, evidence gaps
  "cbsrc.rr.after": {
    what: "What a run produces: collection jobs per source for your scan nodes, a run record with the credits charged and refunded, a proof trail (audit log, node source IPs, the AWS role's CloudTrail calls) and evidence gaps listed as Q0, never assumed safe.",
    why: "The proof trail lets your SOC and auditors confirm exactly what was touched.",
    example: "Run #42: 2 databases, 1 AWS account and 32 server targets: 12.40 credits charged; 1.00 refunded for a database job that failed.",
  },
  // src: frontend/components/cbom/sources/ReviewRunTab.tsx:630, frontend/components/cbom/sources/ReviewRunTab.tsx:53-59,408 — choose groups, estimate the credits, start
  "cbsrc.rr.start": {
    what: "Choose which groups to collect, estimate the credits, confirm the SOC agreement for network scans, then start the run.",
    why: "Credits are charged when the run starts; the estimate shows the cost and what will be skipped first.",
    example: "Servers (612 targets) and one AWS account: 122.40 + 4.00 = 126.40 credits.",
  },
  // src: frontend/components/cbom/sources/ReviewRunTab.tsx:53-59,636, frontend/components/cbom/sources/ReviewRunTab.tsx:633-639 — one box per group; how many sources are ready
  "cbsrc.rr.include": {
    what: "Tick each group of sources to collect in this run; the count shows how many of its sources are ready.",
    why: "Leave out groups whose systems are in a change freeze.",
    example: "Servers · 3 ready.",
  },
  // src: frontend/components/cbom/sources/ReviewRunTab.tsx:698-709 — required when Network is included
  "cbsrc.rr.soc_ack": {
    what: "Confirm that your SOC has agreed the network ranges and scan windows. Required when the run includes Network.",
    why: "Active network probing without SOC agreement is often treated as an incident.",
    example: "Tick after the SOC acknowledged ranges 10.20.0.0/16 and the 22:00-06:00 window.",
  },
  // src: frontend/components/cbom/sources/ReviewRunTab.tsx:423 — the 50 most recent runs
  "cbsrc.rr.runs": {
    what: "The 50 most recent collection runs of this team, newest first, with their status, jobs, assets and credits. Open Results for a run's findings, or Compare two finished runs.",
    why: "Comparing runs shows what changed: new weak keys, fixed ones, expired certificates.",
    example: "Run #42 · Done · 9 done · 1,284 assets · 12.40 charged / 1.00 refunded.",
  },
  // src: frontend/components/cbom/sources/ReviewRunTab.tsx:459,473-476, frontend/components/cbom/sources/runTrigger.ts:8-20 — run number and what started it
  "cbsrc.rr.col.run": {
    what: "The run's number, unique within ZeroShield, and what started it: a Scheduled badge for a scheduled run, a New asset badge for a run started by Scan new assets automatically, and no badge for a run started by hand.",
    why: "Reports and exports name the run by this number, and the badge tells you which runs nobody started by hand.",
    example: "#52 New asset, started after a CMDB import added web-07.bank.local.",
  },
  // src: frontend/components/cbom/sources/ReviewRunTab.tsx:450 — when the run was created
  "cbsrc.rr.col.started": {
    what: "When the run was started.",
    why: "Findings reflect the estate at this time.",
    example: "13 Nov 2026, 11:05 pm IST.",
  },
  // src: frontend/components/cbom/sources/shared.tsx:118-125, backend/utilities/cbom_sources/jobs.py:121-133 — jobs.py run status: partial also when every job succeeded but one reported a partial or failed outcome
  "cbsrc.rr.col.run_status": {
    what: "Queued, Running, Done (every job succeeded completely), Partial (some jobs failed or expired, or a job finished but reported a partial or failed outcome), Failed or Cancelled.",
    why: "A Partial run's results miss the sources whose jobs failed.",
    example: "Partial: 8 of 9 jobs done, 1 expired.",
  },
  // src: frontend/components/cbom/sources/ReviewRunTab.tsx:156-160 — job counts by status
  "cbsrc.rr.col.jobs": {
    what: "The run's collection jobs (one per source) counted by status.",
    why: "Waiting jobs usually mean an offline scan node.",
    example: "8 done · 1 failed.",
  },
  // src: frontend/components/cbom/sources/ReviewRunTab.tsx:469-471 — assets collected
  "cbsrc.rr.col.assets": {
    what: "How many crypto assets the run collected: certificates, keys, protocols, libraries and other items.",
    why: "A sudden drop between runs can mean a source stopped reporting.",
    example: "1,284.",
  },
  // src: frontend/components/cbom/sources/ReviewRunTab.tsx:472-474, backend/utilities/cbom_sources/jobs.py:86-108 — charged and refunded
  "cbsrc.rr.col.run_credits": {
    what: "Credits charged when the run started, and credits refunded for jobs that failed, expired or were cancelled.",
    why: "You pay only for jobs that completed.",
    example: "12.40 charged / 1.00 refunded.",
  },
  // src: frontend/components/cbom/results/RunJobsTable.tsx:28 — scan node or ZeroShield cloud
  "cbsrc.rr.job.runs_on": {
    what: "Where the job ran: a scan node, or ZeroShield's cloud for cloud accounts, CT logs and identity providers.",
    why: "Points you at the node to check when a job fails.",
    example: "node-dc1.",
  },
  // src: frontend/components/cbom/sources/shared.tsx:101-108 — waiting, running, done, failed, cancelled, expired
  "cbsrc.rr.job.status": {
    what: "Waiting (for its node or window), Running, Done, Failed, Cancelled or Expired (never claimed in time; refunded). The note below says why it waits.",
    why: "Expired and failed jobs are refunded and their source has no new results in this run.",
    example: "Waiting · outside the scan window; starts at 22:00.",
  },
  // src: frontend/components/cbom/results/RunJobsTable.tsx:30 — assets the job collected
  "cbsrc.rr.job.assets": {
    what: "How many assets this job collected from its source.",
    why: "Zero from a source that had assets before deserves a look.",
    example: "212 from dc-mumbai-linux.",
  },
  // src: frontend/components/cbom/results/RunJobsTable.tsx:31 — charged for the job; refunded marker
  "cbsrc.rr.job.credits": {
    what: "The credits charged for this job, marked refunded when it failed, expired or was cancelled.",
    why: "Shows which part of the run's cost came back.",
    example: "25.60 refunded: a 128-target server job that expired.",
  },
  // src: frontend/components/cbom/results/RunJobsTable.tsx:32 — how many times the job was tried
  "cbsrc.rr.job.attempts": {
    what: "How many times a node tried this job. A job is retried after a transient failure.",
    why: "Many attempts point at a flaky network path or an overloaded node.",
    example: "2: the first try timed out, the second finished.",
  },
  // src: frontend/components/cbom/results/RunJobsTable.tsx:33 — the job's last error
  "cbsrc.rr.job.error": {
    what: "The last error the job reported, if any.",
    why: "It names the exact failure to fix before the next run.",
    example: "connect timeout to 10.20.0.17:22.",
  },
  // src: frontend/components/cbom/results/RunJobsTable.tsx:79 — sources skipped at start
  "cbsrc.rr.skipped_start": {
    what: "Sources that were not queued when the run started, each with the reason.",
    why: "They are not in this run's results and were not charged.",
    example: "dc-mumbai-windows: the scan node was offline.",
  },
  // ────────────────────────────────────────────────────────────── CBOM Sources: Review & Run, run details
  // src: frontend/components/cbom/results/RunJobsTable.tsx:27 — one job per source
  "cbsrc.rr.job.source": {
    what: "The source this job collected from; each source in the run has one job.",
    why: "Open the source's tab to fix a failed job.",
    example: "dc-mumbai-linux.",
  },
  // ────────────────────────────────────────────────────────────── CBOM Sources: Review & Run, business criticality
  // src: backend/utilities/cbom_sources/posture.py:12-14, backend/utilities/cbom_sources/posture.py:43-47 — impact weight x criticality x exposure
  "cbsrc.rr.criticality": {
    what: "Per source: business criticality (Low x0.5, Medium x1 by default, High x1.5, Critical x2) and internet exposure (from the collected facts, or set; internet-facing x1.5). A finding's risk score is its impact weight times both. Runs snapshot them when they start.",
    why: "Ranks the same weak cipher higher on a critical, internet-facing system than on an internal test box.",
    example: "High finding (7) on a Critical, internet-facing source: 7 x 2 x 1.5 = 21.",
  },
  // ────────────────────────────────────────────────────────────── CBOM Sources: Review & Run, grade inputs (components/cbom/sources/GradeInputsCard.tsx)
  // src: frontend/components/cbom/sources/GradeInputsCard.tsx:3-4, frontend/components/cbom/sources/GradeInputsCard.tsx:29-70 — Mosca X/Y/Z, per-source data lifetime, Q0 gaps; recorded at Start
  "cbsrc.rr.grade_inputs": {
    what: "What the next run's quantum risk grades use, recorded when you start it: the team's Mosca X, Y and Z, each source's own data lifetime (its X), and the evidence Q0 gaps. Later changes apply to new runs only.",
    why: "Without X, Y and Z, quantum-vulnerable assets grade as Unknown, and the record lets an old run's grade be explained later.",
    example: "X 10, Y 3, Z 12; Core banking DB keeps data 25 y; 2 Q0 gaps.",
  },
  // ────────────────────────────────────────────────────────────── CBOM Sources: Review & Run, Scan new assets automatically (components/cbom/sources/NewAssetPolicyCard.tsx)
  // src: frontend/components/cbom/sources/NewAssetPolicyCard.tsx:159-160, backend/utilities/cbom_sources/new_assets.py:378,392 — one run of the whole source, for the owner, charged like Start a scan
  "cbsrc.rr.newasset.card": {
    what: "When a new asset of a kind you switch on is found, ZeroShield starts a run of that asset's whole source by itself. The run belongs to the person who turned this on, is charged like Start a scan, and the window and daily limits below apply.",
    why: "New hosts and sources get a CBOM soon after they appear, instead of waiting for the next schedule or for someone to press Start.",
    example: "A CMDB import adds web-07.bank.local: run #52 (New asset) starts within a minute and charges 0.2 credits.",
  },
  // src: frontend/components/cbom/sources/NewAssetPolicyCard.tsx:112-117, backend/utilities/cbom_sources/new_assets.py:579-583 — the master switch; off by default
  "cbsrc.rr.newasset.enabled": {
    what: "Turns automatic runs for new assets on or off for the team. It is off until someone saves it on; turning it on ticks every kind this server offers, and Save keeps it. The first person to save it owns it.",
    why: "Only the owner or a team admin can change it later, and its runs are started in the owner's name.",
    example: "On, with CMDB imports and host agents ticked.",
  },
  // src: frontend/components/cbom/sources/NewAssetPolicyCard.tsx:33,121-129, backend/utilities/cbom_sources/new_assets.py:101-113 — a fleet host, once it is in a managed source
  "cbsrc.rr.newasset.kind.inventory_host": {
    what: "A host added to the fleet inventory (CSV or JSON import, the API, or an AWS inventory sync). The run starts once the fleet has put the host in a managed source, and collects that whole source.",
    why: "A managed source holds up to 100 hosts, so one new host can start a run of up to 20 credits; the daily credit limit caps it.",
    example: "web-12 imported from a CSV joins managed source linux-batch-3, which is collected once.",
  },
  // src: frontend/components/cbom/sources/NewAssetPolicyCard.tsx:34,121-129, backend/utilities/cbom_sources/new_assets.py:162-173 — a source created by a CMDB import
  "cbsrc.rr.newasset.kind.cmdb_source": {
    what: "A source created by a CMDB import (a CSV file or a ServiceNow pull). The new source is the asset, and the run collects it.",
    why: "Servers your CMDB adds get a CBOM without anyone opening this page.",
    example: "A ServiceNow pull adds db-07.bank.local: one run of that source.",
  },
  // src: frontend/components/cbom/sources/NewAssetPolicyCard.tsx:35,121-129, backend/utilities/cbom_sources/new_assets.py:162-173 — the source of a newly enrolled host agent
  "cbsrc.rr.newasset.kind.host_agent": {
    what: "A host agent that enrolls for the first time (a single agent, or a pod of a Kubernetes agent pool on a new cluster node). The run collects that host's own source; enrolling the same host again starts nothing.",
    why: "A host that joins the fleet through its agent is read at once, charged like one server.",
    example: "A new node joins the cluster: its agent enrolls and one 0.2-credit run collects it.",
  },
  // src: frontend/components/cbom/sources/NewAssetPolicyCard.tsx:134-136, backend/utilities/cbom_sources/new_assets.py:57,180-183 — one automatic run per source per window
  "cbsrc.rr.newasset.window": {
    what: "At most one automatic run per source in this many minutes (15 by default, 5 to 1440). New assets of a source found inside the window wait, and one run covers all of them when it ends.",
    why: "An import of 50 hosts into one source starts one run, not 50.",
    example: "15: hosts added at 10:00 and 10:05 are collected by runs at 10:00 and 10:15.",
  },
  // src: frontend/components/cbom/sources/NewAssetPolicyCard.tsx:137-139, backend/utilities/cbom_sources/new_assets.py:58,71-73 — the daily run cap
  "cbsrc.rr.newasset.run_cap": {
    what: "The most automatic runs the team starts in one day, counted in the team's time zone (20 by default, 1 to 500). A run past the limit is skipped and listed with the reason.",
    why: "Keeps a large import from starting runs all day.",
    example: "20: the 21st automatic run today is skipped as daily limit reached.",
  },
  // src: frontend/components/cbom/sources/NewAssetPolicyCard.tsx:140-142, backend/utilities/cbom_sources/new_assets.py:59,392 — the daily credit cap, counted at Start
  "cbsrc.rr.newasset.credit_cap": {
    what: "The most credits automatic runs may charge in one day (50 by default). Credits count when a run starts; a refund for a failed job goes back to the team balance but not to today's limit. A run that would pass it is skipped and charges nothing.",
    why: "Bounds what automatic runs can spend, whatever is imported.",
    example: "50: with 48 used, a 4-credit run is skipped as daily credit limit.",
  },
  // src: frontend/components/cbom/sources/NewAssetPolicyCard.tsx:144-146, backend/utilities/cbom_sources/new_assets.py:71-78 — network ranges need the SOC agreement
  "cbsrc.rr.newasset.soc": {
    what: "Confirms your SOC has agreed the network ranges and scan windows for automatic runs, as Start a scan asks each time. It is kept with the policy, with who agreed and when.",
    why: "Without it, an automatic run of a network range is skipped as SOC agreement missing.",
    example: "Ticked by the network owner after the SOC signed off the ranges.",
  },
  // src: frontend/components/cbom/sources/NewAssetPolicyCard.tsx:165-169, backend/utilities/cbom_sources/new_assets.py:550-567 — today's use of the caps
  "cbsrc.rr.newasset.today": {
    what: "Automatic runs started and credits charged today against the two daily limits, in the team's time zone, and how many new assets are waiting for their run.",
    why: "Shows how close the team is to the limits before runs start being skipped.",
    example: "3 of 20 runs · 12.4 of 50 credits today (Asia/Kolkata).",
  },
  // src: frontend/components/cbom/sources/NewAssetPolicyCard.tsx:50-84, backend/utilities/cbom_sources/new_assets.py:520-547 — the last 10 decisions
  "cbsrc.rr.newasset.recent": {
    what: "The last 10 decisions: each automatic run started (with a link to its results), new assets a run of their source already covered, and skipped ones with the reason, such as too few credits or the never-scan list.",
    why: "Tells you why a new asset was or was not collected, without reading the audit log.",
    example: "Skipped · db-02 · Not enough credits: nothing was charged.",
  },
} as const satisfies TipAreaText;

export default TEXT;
