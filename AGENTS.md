# Code Security Review

Your goal is to identify security vulnerabilities in the codebase located in the current directory.

---

## Step 1: Codebase Analysis & Threat Modeling

Before running, check if `sast/architecture.md` already exists. If it does, skip this step.

Run the cs-analysis skill directly (this one stays in-session since later steps depend on reading its output).

**Wait for this step to finish before proceeding.**

---

## Step 2: Vulnerability Detection (Parallel)

Run all checks at the same time. Skip any task where the output file already exists.

- Skip Injection if `sast/injection-results.md` already exists.
- Skip Auth if `sast/auth-results.md` already exists.
- Skip Access Control if `sast/access-control-results.md` already exists.
- Skip Output if `sast/output-results.md` already exists.
- Skip Files if `sast/files-results.md` already exists.
- Skip Network if `sast/network-results.md` already exists.
- Skip Crypto if `sast/crypto-results.md` already exists.
- Skip Availability if `sast/availability-results.md` already exists.
- Skip Disclosure if `sast/disclosure-results.md` already exists.
- Skip API if `sast/api-results.md` already exists.
- Skip Platform if `sast/platform-results.md` already exists.

Start **one subagent per check**, all **in parallel**, each with a dedicated task. Give each subagent the same instruction pattern, using the skill name and paths from the table:

> Read `sast/architecture.md` for context, then run the named code security skill. Write all findings to that skill's results file. Clean up any intermediate recon or batch files for that skill when done.

| Skill | Results file | Typical intermediate files to clean |
|-------|-------------|--------------------------------------|
| cs-injection | `sast/injection-results.md` | `sast/injection-recon.md`, `sast/injection-batch-*.md` |
| cs-auth | `sast/auth-results.md` | `sast/auth-recon.md`, `sast/auth-batch-*.md` |
| cs-access-control | `sast/access-control-results.md` | `sast/access-control-recon.md`, `sast/access-control-batch-*.md` |
| cs-output | `sast/output-results.md` | `sast/output-recon.md`, `sast/output-batch-*.md` |
| cs-files | `sast/files-results.md` | `sast/files-recon.md`, `sast/files-batch-*.md` |
| cs-network | `sast/network-results.md` | `sast/network-recon.md` |
| cs-crypto | `sast/crypto-results.md` | `sast/crypto-recon.md` |
| cs-availability | `sast/availability-results.md` | `sast/availability-recon.md` |
| cs-disclosure | `sast/disclosure-results.md` | `sast/disclosure-recon.md` |
| cs-api | `sast/api-results.md` | `sast/api-recon.md`, `sast/api-batch-*.md` |
| cs-platform | `sast/platform-results.md` | `sast/platform-recon.md` |

Wait for all subagents to finish before proceeding.

---

## Step 3: Report Generation

After all subagents from Step 2 finish, generate the final consolidated report.

Skip this step if `sast/final-report.md` already exists.

Launch a single subagent:

> Read all available `sast/*-results.md` files and `sast/architecture.md` for context, then run the cs-report skill to generate `sast/final-report.md` with all findings ranked by severity and confidentiality impact.
