# Valystrum for Google Cloud Build

Google Cloud Build: scan each change with Valystrum for leaked secrets, code weaknesses (SAST) and IaC misconfiguration, and upload a CycloneDX SBOM.

Two scripts and the Cloud Build configurations that run them:

- **`valystrum-scan.sh`** with [`examples/cloudbuild-security-scan.yaml`](examples/cloudbuild-security-scan.yaml)
  scans each pull request for **leaked secrets**, **code weaknesses (SAST)** and **IaC misconfiguration** (Terraform,
  CloudFormation, Kubernetes, Helm, Dockerfile), prints the findings in the build log, and fails the build on a
  critical or high finding.
- **`valystrum-sbom.sh`** with [`examples/cloudbuild-sbom.yaml`](examples/cloudbuild-sbom.yaml) makes a **CycloneDX**
  bill of materials with the official CycloneDX generators and uploads it to your Valystrum software inventory, where
  its components are matched against CVE feeds and your licence policy.

Both are part of the Gold plan and above. This repository is licensed under the Apache License 2.0
([LICENSE](LICENSE)); the Valystrum platform it calls is not. The GitHub equivalents are
`valystrum/valystrum-pipeline` and `valystrum/valystrum-sbom`; the request, the signature and the retries are the same,
and so are the rules that a scan which cannot run or finish fails its build unless you opt out, and that a failed SBOM
upload fails its build.
Releases are listed in [CHANGELOG.md](CHANGELOG.md).

> **Status, 2026-11-20.** Written for Valystrum v0.22.0 and later (app.valystrum.io has run it since 2026-10-30) and for the scripts of v2.0.0 listed in
> [CHANGELOG.md](CHANGELOG.md). The v1.0.0 scripts differ as
> [Updating](#updating) lists (a push, for one, is compared with its previous commit only), and with Valystrum v0.21 a
> finding accepted or marked a false positive in Valystrum still fails the build. Cloud Build cannot be run outside
> Google Cloud, so these configurations were checked against Cloud Build's published schema, and the scripts were run
> end to end in the same images, but not yet in a Cloud Build trigger.


## Quick start

Copy the two scripts of a release into `.valystrum/` in your repository, and the two configurations from `examples/`:

```bash
REL=https://raw.githubusercontent.com/valystrum/valystrum-cloud-build/v2.0.0
mkdir -p .valystrum
curl -fsSL -o .valystrum/valystrum-scan.sh "$REL/valystrum-scan.sh"
curl -fsSL -o .valystrum/valystrum-sbom.sh "$REL/valystrum-sbom.sh"
curl -fsSL -O "$REL/examples/cloudbuild-security-scan.yaml"
curl -fsSL -O "$REL/examples/cloudbuild-sbom.yaml"
```

This README describes v2.0.0; what v1.0.0 does differently is listed under [Updating](#updating).

Replace `acme` in their URLs with your organisation's slug, then follow
[Setup](#setup-from-the-key-to-the-first-green-build): issue the repository's CI key in Valystrum, store its secret in
Google Secret Manager, and create the two triggers.

## Setup, from the key to the first green build

**1. Issue the repository's CI key in Valystrum.** An organisation owner or admin opens **Settings, CI pipeline keys**
and issues a key for the repository as `owner/repo`, which is what Cloud Build names it in `REPO_FULL_NAME`. The secret
(`cs_wh_...`) is shown once; the same key signs the scan and the SBOM upload. Each repository takes one of the plan's
repository slots; rotating a live key does not, but issuing a revoked key again does. Every key names one repository:
there is no organisation-wide key, so a repository without a key of its own is refused with HTTP 401
`Invalid signature: sign with this repository's CI key`, on the scan and on the SBOM upload alike. Over the API, from
a signed-in admin session:

```bash
curl -X POST https://app.valystrum.io/api/v1/<org>/pipeline/config \
  -H "content-type: application/json" -H "cookie: <your signed-in session cookie>" \
  -d '{"repo": "acme/web-api"}'
```

The answer holds the secret as `data.webhookSecret`. `GET /api/v1/<org>/pipeline/config` lists the active
keys (never their secrets), `PATCH /api/v1/<org>/pipeline/config/<keyId>` changes a key's repository or label and
keeps its secret, and `DELETE /api/v1/<org>/pipeline/config/<keyId>` revokes it, which returns its repository slot.
**Settings, CI pipeline keys** lists, issues and revokes keys too. Gold includes 100 repositories and Enterprise a
custom number. From Gold, 25 more are an add-on, priced on the [price list](https://valystrum.com/pricing). A new repository over the allowance
is refused with HTTP 409 `QuotaExceeded`.

**2. Store the secret in Secret Manager** as `valystrum-ci-secret`, and let the trigger's service account read it.
Enable the Secret Manager API in the project first (`gcloud services enable secretmanager.googleapis.com`). The account
to bind is the one selected on the trigger: Cloud Build runs a trigger's builds as that account and ignores one named
in the configuration.

```bash
printf '%s' 'cs_wh_...' | gcloud secrets create valystrum-ci-secret --data-file=-
gcloud secrets add-iam-policy-binding valystrum-ci-secret \
  --member="serviceAccount:<the trigger's service account>" --role=roles/secretmanager.secretAccessor
```

Run the two triggers as a service account of their own. A broadly used account, such as the Compute Engine default
service account that virtual machines and Cloud Run services in a project often run as, would let all of those read
the secret too. A dedicated account needs no more than the Secret Manager Secret Accessor role on `valystrum-ci-secret`
(above) and the Logs Writer role, plus write access to a bucket if you keep the reports (see
[Settings](#settings)):

```bash
gcloud iam service-accounts create valystrum-ci --display-name="Valystrum CI builds"
gcloud projects add-iam-policy-binding <project> \
  --member="serviceAccount:valystrum-ci@<project>.iam.gserviceaccount.com" --role=roles/logging.logWriter
```

Select it on both triggers. Anyone who may act as that account (the Service Account User role on it) and start builds
can read the secret through a build of their own, so grant that role only to the people who manage these triggers.

If an organisation policy limits where resources may live (`constraints/gcp.resourceLocations`, common for EU data
residency), Secret Manager refuses a secret with its default automatic replication: add
`--replication-policy=user-managed --locations=<your region, for example europe-west4>` to `gcloud secrets create`.
The commands in this step put the secret on the command line, where your shell history keeps it. To keep it out, read
it first (and the same way for `gcloud secrets versions add` when you rotate the key):

```bash
read -rs VALYSTRUM_CI_SECRET && printf '%s' "$VALYSTRUM_CI_SECRET" \
  | gcloud secrets create valystrum-ci-secret --data-file=- && unset VALYSTRUM_CI_SECRET
```

Store the secret exactly as Valystrum shows it, with no line break at its end: `printf '%s'` adds none, where `echo`
would, and the build signs with the value exactly as Secret Manager holds it.

**One secret per repository.** Each repository has a key of its own, and the configurations read the secret by a
fixed name in the build's project. Two repositories whose triggers run in the same Google Cloud project therefore need
two secrets: store the second under another name (for example `valystrum-ci-secret-web-app`), grant the trigger's
service account access to it, and change `versionName` in both of that repository's configurations to the new name. A
build that reads another repository's secret is refused with HTTP 401 `Invalid signature`: the scan then fails (it
passes with an `ERROR:` line in its log only when `VALYSTRUM_FAIL_ON_ERROR` is off), and the SBOM build fails. The secret can also
live in another project: name that project in `versionName` and grant the role there.

The configurations read the secret through `availableSecrets` and `secretEnv`, so it reaches the step as
`VALYSTRUM_SECRET` and is never written into the configuration or the log. They also set
`options.logging: CLOUD_LOGGING_ONLY`: a build that runs as a service account you choose has to keep its log in
Cloud Logging or in a bucket of your own. The build log, and with it the findings, is then in Cloud Logging, so that
account needs to write logs (the Logs Writer role). To keep build logs in a Cloud Storage bucket of your own instead,
use `GCS_ONLY` with a `logsBucket`.

**Rotating the key.** Issuing the key again for the same repository under **Settings, CI pipeline keys** rotates its
secret. Over the API, add `"regenerateSecret": true` to the step 1 call; without it, the call leaves the secret alone
and returns none. The old secret stops working at once, so add the new one as a new version straight away, then
disable the old version:

```bash
printf '%s' 'cs_wh_...' | gcloud secrets versions add valystrum-ci-secret --data-file=-
gcloud secrets versions disable <the old version's number> --secret=valystrum-ci-secret
```

The configurations read `versions/latest`, so the next build signs with the new secret. A build that read the old one
is refused with HTTP 401 `Invalid signature`: the scan fails (it passes with an `ERROR:` line only when
`VALYSTRUM_FAIL_ON_ERROR` is off), and the SBOM build fails. Rotating a live key never takes a repository slot; issuing a revoked key again takes one.
A rotation also starts the repository's order of scans and of complete SBOM uploads again (see
[The branch](#the-branch) and [The SBOM upload](#the-sbom-upload)).

**3. Copy the files into your repository:** `valystrum-scan.sh` and `valystrum-sbom.sh` to `.valystrum/`, and the two
configurations from `examples/`. Replace `acme` in the URLs with your organisation's slug. **Settings, CI pipeline
keys** shows the scan's URL; the SBOM's is the same with `sbom/ingest` in place of `pipeline/scan`. If your default
branch is not `main`, change `VALYSTRUM_DEFAULT_BRANCH=main` in `cloudbuild-security-scan.yaml`, and the `^main$` of
the push triggers in steps 4 and 5, to its name. With a wrong name, your real default branch counts as one branch among
the others: a fix there closes a finding only when no other branch's latest scan still finds it.

**4. Create the scan's trigger.** With the repository connected to Cloud Build (GitHub, GitHub Enterprise, GitLab or
Bitbucket through a Cloud Build repository connection), create a trigger on **Pull request** events for your target
branches, with the configuration `cloudbuild-security-scan.yaml`. Add a second trigger on **Push to a branch**
(`^main$`) with the same configuration, so each merge is scanned and the default branch decides what a fix closes (see
[The branch](#the-branch)).

A pull request's build runs the configuration and `.valystrum/valystrum-scan.sh` as the pull request has them, as the
trigger's service account, so it can read `valystrum-ci-secret`. Someone outside your organisation could change them to
print the secret, and the secret signs scans and SBOM uploads that close this repository's findings in Valystrum. Set
the trigger's **Comment control**, where the connection offers it, to **Required except for owners and
collaborators**: a pull request from anyone else then builds only after an owner or collaborator comments `/gcbrun` on
it. Where it does not, require approval before the trigger's builds run. Read any change to `.valystrum/` and the
configurations before you let such a build run. A pull request from a fork (its `_HEAD_REPO_URL` names another
repository than `REPO_FULL_NAME`) is sent as `<fork owner>/<fork name>:<branch>`, a name no branch of your repository
can have (git refuses a colon in a branch name), so a fork's `main` never counts as your default branch.

**5. Create the SBOM's trigger** on **Push to a branch** (`^main$`) with `cloudbuild-sbom.yaml`. The example installs an
npm project's dependencies first, in the same pinned image: the generator reads the installed `node_modules`, not the
lockfile alone, and an SBOM with no components fails the build. For Python, Go or Maven, use an image with that
toolchain (python3 with venv, go, or mvn) and bash, curl and openssl.

**6. Make the scan a merge gate.** Cloud Build reports each build to the pull request as a check (GitHub) or a
pipeline status (GitLab, Bitbucket). Require it in the branch's protection rules. The build fails on a critical or
high finding; only a required check stops the merge.

**7. Open a pull request.** A green first build reads `Scan complete: 0 finding(s), passed=true.` Once the change
reaches `main` and the SBOM trigger runs, its build reads
`Ingested N components into Valystrum as source 'acme/web-api'; removed 0 it no longer lists.` The scan then shows in
Valystrum's **Dev Pipeline** module, its findings in **Findings**, and the components under **SBOM & Licences**.

When the build's clone is shallow, the scan fetches the history and the target branch from `origin` before it diffs
(`Shallow clone detected: fetching history so the diff has a base.`). If the target branch cannot be fetched, the scan
warns `Base '...' is not in this clone` and compares with the previous commit, so it reads only the last commit's
changes. If the clone holds only the commit built and the build cannot fetch from your repository, there is no previous
commit either: the scan compares the commit with itself, reports `No changes to scan.` and passes without checking
anything. Check the first builds of both triggers for `Diffing <base>...HEAD` followed by `N file(s) changed.` with N
above 0, and, from the second push of `main` on, the push trigger's builds for
`Comparing with <commit>, the last commit of main that Valystrum scanned.` before it (see [The branch](#the-branch)). A
push build that diffs nothing gives the default branch no read of the code.

## The security scan

### What it checks

| Check | Reads | Finds |
|---|---|---|
| Leaked secrets | the lines the change adds | AWS access keys, GitHub tokens, Stripe live secret keys, private keys, Azure storage account keys, Azure Service Bus and Event Hubs shared access keys and Azure DevOps personal access tokens (critical); Google API keys, Slack tokens and Azure SAS tokens (high); JWTs and generic API keys (medium: reported, never blocking) |
| Code analysis (SAST) | each changed file, whole | weaknesses in JavaScript and TypeScript, Python, Java, Go, C#, Scala, Kotlin, Swift and Objective-C, with Opengrep and a licence-clean rule pack: an error-level rule is high, a warning medium, an info low, and command, SQL, code or eval injection, unsafe deserialisation, hard-coded credentials and SSRF are critical |
| IaC | each changed file, whole | Terraform, CloudFormation, Kubernetes, Helm and Dockerfiles, with Trivy's checks: critical, high and medium as Trivy grades them; low is not reported |

A Google Cloud service account key file is found by its private key (critical). Google OAuth client secrets and access
tokens are not among the secret families. Secrets are not reported in the common lock files (`package-lock.json`,
`yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Gemfile.lock`, `go.sum`, `Cargo.lock`), in `node_modules`, `vendor`,
`dist`, `build`, `out`, `coverage` or `.next` directories, in minified, snapshot or source-map files, or in `.example`,
`.sample`, `.template` or `.dist` files, and neither is a value that reads as a placeholder (one containing `example`,
`xxxx`, `placeholder`, `changeme`, `your_key` (or `your_token`, `your_secret`), `dummy` or `redacted`, or a `<...>`
stand-in). Ruby, PHP, C and any language not listed get the secret check only. Code analysis and the IaC checks see
only the files the script sends, so a Helm value set in a file the change did not touch is unknown to them. Trivy
checks a Terraform module as a whole, so a change to one `.tf` or `.tf.json` file also sends every other Terraform file
in its directory (`*.tf`, `*.tf.json`, `*.tfvars` and `*.tfvars.json`, not its subdirectories), after the changed files
and within the same caps, with the list of them. Valystrum counts a Terraform file as read only when every file on its
directory's list arrived: a module read in part can miss a finding that is still there. The two engines run
side by side with 20 seconds each and Valystrum waits 25 seconds, so a large change set can come back as `timeout` (a
`WARNING:` line, see [What blocks a merge](#what-blocks-a-merge-and-what-does-not)).

### Settings

The configuration sets these in the step's `env`, or works them out from Cloud Build's substitutions
(`options.automapSubstitutions: true` hands every substitution to the step as a variable).

| Variable | Default | What it does |
|---|---|---|
| `VALYSTRUM_SCAN_URL` | required | `https://app.valystrum.io/api/v1/<org>/pipeline/scan` |
| `VALYSTRUM_SECRET` | required | The repository's CI secret, from Secret Manager |
| `VALYSTRUM_REPO` | `REPO_FULL_NAME` | The repository as its CI key names it. It picks the key, so it must match exactly |
| `VALYSTRUM_BRANCH` | `_HEAD_BRANCH`, or `BRANCH_NAME` on a push | The branch the change is on. Without it the scan gates the change but closes nothing in Valystrum |
| `VALYSTRUM_HEAD_REPO` | set by the example when `_HEAD_REPO_URL` names another repository than `REPO_FULL_NAME` | A fork's `owner/name`: the branch is then sent as `<fork owner>/<fork name>:<branch>`, so a fork's branch never counts as one of yours |
| `VALYSTRUM_DELETED_BRANCH` | not set | A branch that is gone: the script tells Valystrum and scans nothing (see [The branch](#the-branch)) |
| `VALYSTRUM_BASE` | `_BASE_BRANCH` | What the change is compared with: a pull request's target branch, fetched when the clone lacks it. On a push, which names none, the branch's last commit Valystrum scanned when the pushed commit descends from it, else the previous commit |
| `VALYSTRUM_COMMIT` | `COMMIT_SHA` | The commit scanned |
| `VALYSTRUM_PR_NUMBER` | `_PR_NUMBER` | The pull request's number |
| `VALYSTRUM_SEQUENCE` | not set | Cloud Build numbers no builds, so the scan sends no run number and Valystrum orders a branch's scans by the commit's time (see The branch). Set it only to a number that grows with each new build and that a retry keeps |
| `VALYSTRUM_DEFAULT_BRANCH` | `main` in the example; else what the clone's `origin` names | The repository's default branch: a scan of it decides a finding once it has read the file. Left unknown, the build warns |
| `VALYSTRUM_REPOSITORY_PROVIDER`, `VALYSTRUM_REPOSITORY_ID` | not set | Both or neither: the repository's host (`github`, `gitlab`, `bitbucket` or `azure-devops`) and that host's own id for it, sent as `repositoryProvider` and `repositoryId`. Cloud Build names no such id, so the example sets neither. With Valystrum v0.50.0 and later the scan is filed under the repository's record for that host; the id only confirms a record that already holds it under that name, and never renames one |
| `VALYSTRUM_PATHS` | empty | Space-separated pathspecs that narrow the diff, and so the secret scan. A file renamed or moved into or out of them is kept with both its paths. The files sent for code analysis are every changed file all the same |
| `VALYSTRUM_SEND_FILES` | `true` | Send the changed files, which code analysis and the IaC checks need. Off, only secrets are scanned |
| `VALYSTRUM_FAIL_ON_FINDINGS` | `true` | Fail the build on a critical or high finding. Off, the build only reports |
| `VALYSTRUM_FAIL_ON_ERROR` | `true` | Fail the build when the scan could not run (no jq, no answer, a refusal such as a wrong secret or HTTP 413 over 2 MB), the platform could not complete it, its code and IaC scanner did not finish the files sent, or Valystrum could not read every line of the change for secrets (a file of the diff it could not read, a binary file read only in part or not at all): nothing, or not everything, was checked. Only `false` lets such a build pass with a warning, which accepts that a change nobody checked goes through |
| `VALYSTRUM_OUT_DIR` | `valystrum-reports` | Where the outputs go: `summary.md` and `valystrum-scan.env` (`VALYSTRUM_PASSED`, `VALYSTRUM_FINDINGS`, `VALYSTRUM_SCAN_ID`, `VALYSTRUM_CHECKED`; `VALYSTRUM_CHECKED` and `VALYSTRUM_PASSED` are `false` when the scan did not run or finish), which later steps of the same build can read from the workspace |

The step's image, `buildpack-deps:trixie-scm` pinned by digest, has bash, git, curl and openssl. It has no jq, so the
script fetches jq 1.8.2 and checks it against its SHA-256 before it runs it (x86_64 and arm64).

The script also reads `VALYSTRUM_ANNOTATIONS`, `VALYSTRUM_CODEQUALITY` and `VALYSTRUM_JUNIT`, which the Azure Pipelines,
GitLab and AWS CodeBuild integrations use; Cloud Build has no view for them. It reads `VALYSTRUM_COMMENT_PROVIDER`,
`VALYSTRUM_COMMENT_TOKEN`, `VALYSTRUM_COMMENT_API`, `VALYSTRUM_COMMENT_PROJECT` and `VALYSTRUM_COMMENT_REPOSITORY`
too, with which Valystrum comments on a GitLab merge request or an Azure Repos pull request. The configurations here
set none of them, and a GitHub or Bitbucket repository gets no comment. A GitLab repository could set them (`gitlab`, a
project access token, the instance's `/api/v4` URL and the numeric project id), but that has not been tried from Cloud
Build. When they are set, the token goes with each pull request's scan, is used for that comment and is never stored.

The workspace is discarded when the build ends. To keep `summary.md`, the SBOM build's `sbom.cdx.json`, or a JUnit
report (`VALYSTRUM_JUNIT` set to a path under `valystrum-reports/`), add an `artifacts` section to the configuration
and let the service account write to that bucket:

```yaml
artifacts:
  objects:
    location: gs://<your bucket>/valystrum/
    paths: ['valystrum-reports/*']
```

### The branch

The configuration sends the pull request's head branch, or the pushed branch, and each scan that reads a file in full
is that branch's read of it. Once the repository's default branch (`VALYSTRUM_DEFAULT_BRANCH`) has read a file, its
scans decide that file's findings: a fix closes a finding when it reaches the default branch, and a pull request or an
old branch that still carries the finding neither reopens nor holds it. Until the default branch has read the file,
every branch that read it holds the finding while its latest scan still finds it, so a fix on a pull request closes a
finding only when the default branch has not read that file and no other branch still finds it. Add the push trigger
on the default branch (step 4) so it reads the code. A leaked secret is the one exception: when no scan that decides
it still finds it, its finding stays open with the note
`No longer visible to the code scan of <day>: confirm you rotated it, then close it`, because whoever copied the
secret still has it. A file the change deletes closes its other findings as a fix does, and a renamed or moved file
takes its findings to its new path (if that move fails, the next scan finishes it). The script asks git for renames
over the whole change, before `VALYSTRUM_PATHS` narrows it, and counts a file as renamed when at least 30% of it is
kept, so a file moved into or out of your paths, or moved and largely rewritten, keeps its findings; a path with any
character in it, a non-ASCII one or a double quote included, is read as it is.

Three cases prove no fix. A Terraform file needs its whole directory sent (see [What it checks](#what-it-checks)). A
file where the scan reports a leaked secret is not read for code and IaC findings, since a finding on the secret's own
line is reported once, as the secret. And a finding whose rule the scan no longer runs (Valystrum moved its rule pack,
a scanner's version or the IaC severity floor, and that rule did not run) is not taken for fixed: a critical or high
one stays open with the note `No longer checked by the code scan of <day>: the check that raised it was retired.
Confirm it is fixed, then close it`, and a lower one is resolved with `Resolved by the code scan of <day>: no longer
checked, as the scan's rules changed and no longer run the rule that raised it`.

Cloud Build runs no build when a branch is deleted or a pull request closed, so Valystrum is not told: a finding only
an unmerged pull request's branch carried stays open until a scan of the default branch reads the file without it, or
until you resolve it. A build of your own that runs the script with `VALYSTRUM_DELETED_BRANCH` set to the branch (for
example from a webhook trigger fed by your repository's branch deletion events) tells Valystrum, and scans nothing.
That build needs `VALYSTRUM_SCAN_URL`, `VALYSTRUM_SECRET` and `VALYSTRUM_REPO` as the scan does, and the script, but no
history. For a fork's pull request, also set `VALYSTRUM_HEAD_REPO` to the fork's `owner/name`, as the scan's
configuration does, or the deletion names your own branch of that name. Valystrum never takes the default branch as
deleted. The log reads `Valystrum was told <branch> is gone: it no longer holds the N finding(s) it had read.`, or a
`ERROR:` that it could not be told (no answer, a refusal, or an answer that is not Valystrum's), which fails the build
(with `VALYSTRUM_FAIL_ON_ERROR=false` it is a `WARNING:` and the build passes). A finding no other
branch holds is then resolved by the default branch's next scan, whatever files that scan reads, noted
`no branch holds it any more, since the branch that carried it was deleted`. A leaked secret instead asks you to
confirm its rotation, and its **Secrets** rows stay.

Cloud Build numbers no builds, so Valystrum orders a branch's scans by the commit's time: a build of an older commit
that finishes after a newer one, or a retried old build, cannot reopen what the newer scan closed or close what it
saw. A force-push back to an older commit is the older scan too, so the branch's findings stand as the newer commit's
scan left them until the next push. Cloud Build does not name the commit before a push, so a push build asks
Valystrum for the last commit of the branch it scanned and compares with it when the pushed commit descends from it:
a push of several commits is read whole, so a secret added in an earlier commit of the push is seen too. A secret added
and then overwritten inside one push is not: the diff holds only what the push changed overall, though the secret stays
in the repository's history. The first push of a branch, a push after a force-push that dropped that commit, a retry of
the commit Valystrum last scanned, and a pull request build whose target branch could not be fetched compare with the
previous commit instead, and read only that commit's change: a secret added in an earlier commit is then not seen, and
code analysis and the IaC checks read only the files that commit touched. So does a push build whose question
Valystrum refused or did not answer, and that fallback prints no warning. A push build that compares with the last
scanned commit logs `Comparing with <commit>, the last commit of <branch> that Valystrum scanned.` before `Diffing`;
without that line, it compared with the previous commit.

The commit's time is its committer time as git records it, not the time of the push: a rebase or an amend gives the
commit a new time, so its scan counts as newer, and a commit made on a machine whose clock ran behind counts as older
than it is. The time is kept to the second, so two commits made in the same second count as equally new, and whichever
of their builds finishes last decides. When the build cannot read the commit's time (the commit is not in the clone),
the time the scan reached Valystrum orders it instead. Cloud Build's `BUILD_ID` is an identifier, not a count, so it
cannot serve as `VALYSTRUM_SEQUENCE`. A value that is not all digits is dropped without a warning, and the scan then
sends no run number. Setting a run number later is safe: two scans are compared by run number only when both carry one,
and by the commit's time otherwise.

Findings are kept per repository name. Rebinding a renamed repository's key to the new name (see
[Troubleshooting](#troubleshooting)) moves the old name's findings to the new one, one you accepted or marked a false
positive included, with your verdict (noted `Moved: the repository <old> is now <new>`), and its scans and its
**Secrets** rows with them, so the new name's scans refresh and close them; a finding the new name already has stays
where it is. With a key issued for the new name instead, nothing moves: resolve the old name's findings in
**Findings**. Alternatively, keep the old name: leave the key as it is and set `VALYSTRUM_REPO` (the scan) and
`VALYSTRUM_SOURCE` (the SBOM) in the steps' `env` to the name it names. A rotation or a rebind also starts the
repository's order again: a run number you set is then compared with the earlier scans by the commit's time, and the
next complete SBOM upload is taken whatever its commit's time.

### What blocks a merge, and what does not

The build fails when the scan reports any **critical or high** finding (with `VALYSTRUM_FAIL_ON_FINDINGS=true`). Code
analysis and the IaC checks read the whole of every changed file, so a critical or high finding already in a file the
change touches fails the build too, even on a line the change did not touch. The secret scan reads only the lines the
change adds.

A finding someone decided on in Valystrum does not block. One marked accepted risk or false positive there is still
listed in the build log (see [Where the findings show](#where-the-findings-show)) but no longer fails the build;
resolving one does not count (a scan that finds it again reopens it, and it blocks). A verdict belongs to the finding,
and Valystrum keeps one finding per repository, rule and file. Accepting one, or marking it a false positive,
therefore takes every critical or high hit of that rule in that file off the gate, a new one on another line included
(for a leaked secret, any later key of the same kind in that file). Accept a finding only when that is what you mean,
or fix the code instead.

A `nosemgrep` comment in code, or `trivy:ignore:<check>` in an infrastructure file, silences a finding too, on the
record: the build log still lists it, it does not fail the build, and Valystrum records it as an accepted risk naming
the file, line and commit, so its register shows what was silenced, where and in which commit. That record takes
nothing else off the gate. Take the comment out and the next scan fails on it again.

A scan that did not run, or did not finish, fails the build: a change nobody checked must not pass as one that was
checked. That is when the build has no jq and cannot fetch one, when the scan endpoint cannot be reached, times out,
answers a 5xx after three attempts or refuses the request (HTTP 413 over 2 MB included), when the platform answers
that it could not complete the scan, when its answer is not one JSON object carrying a verdict (a proxy's page, a body
without a boolean `passed` and a list of `findings`, one that lists `errors`), when its code and IaC scanner answered
anything but `ok` for the files sent, when the changed files took the request over 2 MB and went without their
contents, or when Valystrum could not read every line of the change for secrets (a file of the diff it could not read,
or a binary file read only in part or not at all). `valystrum-scan.env` then reads `VALYSTRUM_CHECKED=false` and `VALYSTRUM_PASSED=false`, whatever
`VALYSTRUM_FAIL_ON_ERROR` says. An `ERROR:` line says what happened, that nothing (or not everything) was checked, and
how to opt out. `VALYSTRUM_FAIL_ON_ERROR=false` is that opt-out: each of these then passes with a `WARNING:` line that
says what did not run, and you accept that a change nobody checked, an outage of Valystrum's or a request over 2 MB,
goes through. A configuration copied from a release before this one sets it to `false` itself.

A file left out on its own (over 512,000 bytes, past the 300th, past about 1.5 MB of contents) is not sent, so its code
and IaC are not analysed (its diff is still read for secrets). That does not fail the build: a `WARNING:` line and the
summary name each such file (20 at most, then a count). A file is measured as it is sent, in UTF-8: each byte of
another encoding counts three.

A scan whose code scanner was busy or timed out (it serves every organisation from two slots) goes again, whole, at
most three tries 15 to 25 seconds apart, each a scan of its own in Valystrum; a timeout on the third fails the build
as above. So does a clone whose history is cut off, when the build cannot deepen it and no diff shows the change
(`the history needed to find the changed files is missing`): fetch the full history before the scan step. A
repository's first commit passes with nothing to scan. A change of documents only passes only when the code scanner
answers `ok`, as any other change.

An incomplete setup fails the build whatever `VALYSTRUM_FAIL_ON_ERROR` says: an empty `VALYSTRUM_SCAN_URL`,
`VALYSTRUM_SECRET` or `VALYSTRUM_REPO`, or a build whose source is not a git checkout. A clone that holds only the
commit built and cannot fetch its base is not one of them: it reports `No changes to scan.` and passes, having checked
nothing (step 7).

Each build is judged on its own scan's findings: a critical or high finding fails it unless a verdict in Valystrum or
an inline comment has taken it off the gate.

### Where the findings show

Cloud Build has no annotation format of its own, so the findings go to the build log: a summary table, then one line
per finding (`CRITICAL SECRET-aws_access_key deploy.env:1 ...`), with `ERROR:` and `WARNING:` lines for what failed
or did not run.

A finding a verdict or an inline comment took off the gate is still listed in the log and the summary, in the same
form as one that blocks: the log does not yet say which. A build whose log ends `passed=true` and still lists a
critical or high finding had it taken off the gate. In Valystrum, the scan's page in **Dev Pipeline** says how many
critical and high findings were suppressed inline or accepted, and **Findings** shows each one's status.

Unlike the GitHub Action, these configurations get no comment on the pull request (see [Settings](#settings) for
GitLab): the result reaches it as the build's status (step 6), and the findings are in the build log and Valystrum.
The log stays in your Google Cloud project: on GitHub the check links to the build in the Google Cloud console, so a
developer without access to the project sees the build fail but not why. Give the people who fix findings the Cloud
Build Viewer role, and Logs Viewer since the log is kept in Cloud Logging, or let them read the scan in Valystrum's
**Dev Pipeline** module.

In Valystrum the findings show in the **Dev Pipeline** module and **Findings**, one finding per repository,
rule and file. A detected secret is also listed under **Data Security**, **Secrets**, scoped to this repository and
file, so the same key leaked in two repositories stays two findings. It is only ever shown as a masked preview
(`AKIA••••3456`): in the log, in **Findings** and under **Data Security**, **Secrets**.

## The SBOM upload

The SBOM build has no opt-out: an empty `VALYSTRUM_INGEST_URL`, `VALYSTRUM_SECRET` or `VALYSTRUM_SOURCE`, a
missing manifest, an SBOM with no components, a jq that cannot be fetched, or an upload that is refused or still
unanswered after four attempts fails it. An upload that connects but gets no answer has no time limit of its own: it
waits until the build times out (see [Troubleshooting](#troubleshooting)).

### Settings

| Variable | Default | What it does |
|---|---|---|
| `VALYSTRUM_INGEST_URL` | required | `https://app.valystrum.io/api/v1/<org>/sbom/ingest` |
| `VALYSTRUM_SECRET` | required | The repository's CI secret, from Secret Manager |
| `VALYSTRUM_SOURCE` | `REPO_FULL_NAME` | The label the components are grouped under. It also picks the CI key, so it must equal the repository the key was issued for |
| `VALYSTRUM_PATH` | `.` | The directory holding the manifests. Its subdirectories are not searched |
| `VALYSTRUM_ECOSYSTEM` | `auto` | Every generator whose manifest is present, or a space-separated subset of `npm python go maven` (`npm` also reads Yarn and pnpm projects) |
| `VALYSTRUM_ASSET` | empty | The name or hostname of the Valystrum asset these components belong to. When empty, the components link to an asset whose name or hostname equals `VALYSTRUM_SOURCE` (case aside), if there is one |
| `VALYSTRUM_COMPLETE` | `false` (the example sets `true`) | `true` when this build's SBOM is the whole of the source: the source's components it no longer lists are removed in Valystrum and their CVE findings resolve, unless the CVE still affects the version the SBOM now lists for that package (the finding then moves to that version and stays open); a licence that no listed component carries any more resolves its finding. This holds only when every named component in the SBOM carries a version. Otherwise the upload only adds, says nothing, and `VALYSTRUM_REMOVED` reads `0`. Only from the default branch; `false` when several builds or steps upload parts of one source (see [Several directories](#several-directories)). Valystrum honours it only for a run of the default branch: the upload names its branch and the default branch, and an upload from any other branch only adds |
| `VALYSTRUM_SEQUENCE` | not set | With `VALYSTRUM_COMPLETE`, orders the source's complete uploads by this run number, else by the commit's time. Cloud Build numbers no builds, so leave it unset unless you have a number that grows with each new build and that a retry keeps |
| `VALYSTRUM_BRANCH` | `BRANCH_NAME` | The branch the build is on, sent with a complete upload |
| `VALYSTRUM_DEFAULT_BRANCH` | `main` in the example; else what the clone's `origin` names | The repository's default branch, sent with a complete upload: only a build of it removes components |
| `VALYSTRUM_REPOSITORY_PROVIDER`, `VALYSTRUM_REPOSITORY_ID` | not set | Both or neither, and only when `VALYSTRUM_SOURCE` is the repository: its host (`github`, `gitlab`, `bitbucket` or `azure-devops`) and that host's own id for it, sent as `repositoryProvider` and `repositoryId`. Cloud Build names no such id, so the example sets neither. With Valystrum v0.50.0 and later the upload is filed under the repository's record for that host; the id only confirms a record that already holds it under that name, and never renames one |
| `VALYSTRUM_OUT_DIR` | `valystrum-reports` | Where `sbom.cdx.json`, `valystrum-sbom.env` (`VALYSTRUM_COMPONENTS`, `VALYSTRUM_REMOVED`) and `summary.md` go |

With `VALYSTRUM_COMPLETE` true, Valystrum takes the upload as the whole source only when `VALYSTRUM_BRANCH` and
`VALYSTRUM_DEFAULT_BRANCH` are the same: an upload from any other branch, or one that names neither, adds its
components, removes none, and the build's log says why. A complete upload replaces only the ecosystems it lists, so
when a generator did not run (its manifest moved, or `VALYSTRUM_ECOSYSTEM` left it out) that ecosystem's components and
their findings stay. A licence the SBOM does not report leaves the one Valystrum holds for the component, so its
licence finding stays open, and a package listed at a version Valystrum cannot compare with an advisory (`4.17.x`,
`latest`) keeps its CVE findings open.

Two pushes in quick succession start two builds side by side. Cloud Build numbers no builds, so the script sends the
commit's time with a complete upload, and Valystrum ignores one from an older commit that finishes last; the build's
log says so. Two uploads that Valystrum processes at the very same moment can still mix their sets; the next complete
upload sets it right. Rotating the repository's key, or rebinding it to a new name, starts that order again, so the
next complete upload is taken whatever its commit's time.

New components are checked against the vulnerabilities Valystrum already knows as soon as they arrive.

A source that is no longer uploaded (a renamed repository, an archived one) keeps its components and their open
findings. A renamed repository uploads under its new name once its key is rebound with the `PATCH` in
[Troubleshooting](#troubleshooting), because `VALYSTRUM_SOURCE` is `REPO_FULL_NAME`; the old name stays a source of its
own until you retire it. Its page under **SBOM & Licences** has a **Retire this source** panel: **Retire source**,
confirmed with **Yes, retire**, removes its components, resolves their CVE matches and resolves their open CVE and
licence findings with a note that the source was retired. Accepted risks and false positives stay. From a signed-in
session, `POST /api/v1/<org>/sbom/retire` with `{"source": "<the old name>"}` does the same. An upload under the same
name later starts the source again. The scan's findings stay under the old name too (see [The branch](#the-branch)).

A repository that still exists but rarely changes shows as stale under **SBOM & Licences** too, once its last upload is
more than 30 days old. To keep its SBOM fresh, add a manual trigger on the default branch with `cloudbuild-sbom.yaml`
and run it on a schedule (the trigger's **Run on schedule** creates a Cloud Scheduler job for it).

### The generators

| Manifest | Generator | How it and everything it installs are locked |
|---|---|---|
| `package-lock.json`, `yarn.lock` or `pnpm-lock.yaml` (read from the installed `node_modules`) | `@cyclonedx/cyclonedx-npm` 7.0.1 | its whole tree from a lock file carried in the script (`npm ci`), each package by its SHA-512, fetched through your npm registry; nothing is resolved |
| `poetry.lock`, `Pipfile.lock` or `requirements.txt` (the first found) | `cyclonedx-bom` 9.0.2 | its whole tree from a hashed requirements file carried in the script (`pip --require-hashes --no-deps`), each wheel by its SHA-256, in a virtual environment; nothing is resolved |
| `go.mod` | `cyclonedx-gomod` 1.12.0 | `go run` at that version builds from the module's own `go.sum`, every module checked against Go's checksum database (sum.golang.org) |
| `pom.xml` | `cyclonedx-maven-plugin` 2.9.3 | the plugin's version fixes every dependency's version, each checked against the repository's checksums (`--strict-checksums`) |

Each generator is pinned to its newest release of 2026-12-06. The Python lock covers CPython 3.9 and later on Linux
(x86_64 and aarch64); the npm generator runs without its optional schema validators, which Valystrum does not need
because it reads the components itself. The npm generator lists nested packages at the top level
(`--flatten-components`), and the Go generator reads each module's licence (`-licenses`). Several ecosystems in one
directory are merged into one component list, nested components included.

A Yarn or pnpm project is read, like an npm one, from the `node_modules` its install left, so install before the
script (`yarn install --frozen-lockfile` or `--immutable`, `pnpm install --frozen-lockfile`). A `yarn.lock` or
`pnpm-lock.yaml` with no `node_modules` beside it (Yarn Plug'n'Play installs none: set `nodeLinker: node-modules`)
fails the script and says so, and a pnpm workspace (`pnpm-workspace.yaml`) gives its root package's dependencies
only, with a warning.

A component whose SBOM names no licence is listed under **SBOM & Licences** as licence not reported and raises no
licence finding, so your licence policy does not judge it. Python components arrive so, since the generator reads a
lock or requirements file, which names no licence, and so may a package of your own that declares none: check those by
hand where your policy needs it. A complete upload resolves a licence finding raised earlier for such a component.

The npm generator asks for Node.js 20.18 or later (22.9 or later on the 22 line) and npm 9 or later. It is installed
from the registry your project's npm configuration names, but in a directory of its own, so credentials kept only in
the repository's `.npmrc` do not reach it: a registry that needs a token, such as an Artifact Registry npm repository,
needs that token in the build's user-level `~/.npmrc` (Cloud Build keeps the home directory from step to step). A
Python mirror has to serve PyPI's own wheels, or the hash check refuses them.

### Several directories

The SBOM step reads only the directory `VALYSTRUM_PATH` names. For manifests in further directories, add an install
step and an SBOM step per directory to `cloudbuild-sbom.yaml`:

```yaml
  - id: install-billing
    name: node:26.14.0-trixie@sha256:7cac8c49096be811e6fd4b965ace0998580f863837b09ad882cc236c461ac48a
    dir: services/billing
    entrypoint: npm
    args: ["ci", "--ignore-scripts", "--no-audit", "--no-fund"]

  - id: valystrum-sbom-billing
    name: node:26.14.0-trixie@sha256:7cac8c49096be811e6fd4b965ace0998580f863837b09ad882cc236c461ac48a
    env:
      - VALYSTRUM_INGEST_URL=https://app.valystrum.io/api/v1/acme/sbom/ingest
      - VALYSTRUM_PATH=services/billing
      - VALYSTRUM_COMPLETE=false
      - VALYSTRUM_OUT_DIR=valystrum-reports/billing
    secretEnv:
      - VALYSTRUM_SECRET
    script: |
      #!/usr/bin/env bash
      export VALYSTRUM_SOURCE="${VALYSTRUM_SOURCE:-${REPO_FULL_NAME:-}}"
      exec bash .valystrum/valystrum-sbom.sh
```

Each such step uploads under the repository's one source, so set `VALYSTRUM_COMPLETE=false` on all of them, the
example's own step included: a complete upload removes the components the other steps sent. To remove what is gone,
either generate once from a manifest that covers every module (a Maven aggregator `pom.xml` is built with
`makeAggregateBom`) with `VALYSTRUM_COMPLETE=true`, or give each module a source of its own. In that case, issue a key
for exactly that label (for example `acme/mono/billing`; each label takes a repository slot), store its secret in
Secret Manager under a name of its own that the trigger's service account may read, add it to `availableSecrets` with
an `env` of its own (`VALYSTRUM_SECRET_BILLING`), list that name in the step's `secretEnv`, and add
`export VALYSTRUM_SECRET="$VALYSTRUM_SECRET_BILLING" VALYSTRUM_SOURCE=acme/mono/billing` to the step's script before its
`exec` line. A module with a source of its own can then upload with `VALYSTRUM_COMPLETE=true`.

## What is sent, and what never is

The scan sends the repository name, the branch, the commit, the pull request's number, the commit's committer time
(`committedAt`, never later than now), the repository's default branch (`defaultBranch`) and, only when you set
`VALYSTRUM_SEQUENCE`, a run number (`sequence`), the diff (base64) and, with `VALYSTRUM_SEND_FILES`, the changed
files' contents, with every other Terraform file of each directory a changed one is in and that directory's list
(`modules`): at most 300 files, each at most 512,000 bytes, about 1.5 MB in all, binary files never (a file left out
is named in the log and the summary, and its code and IaC are not analysed); the whole request must stay under 2 MB
(over it, the files go without their contents, only secrets are scanned, and the build fails unless
`VALYSTRUM_FAIL_ON_ERROR=false`; a request still over 2 MB without
them is refused with HTTP 413).
The diff carries every changed file's text, whatever a `.gitattributes` or the runner's diff settings say, and a
deleted file as its header alone. A binary file (a NUL byte in the first 8000 bytes of its committed content, git's
own test) goes after the text files as its printable text (split at NUL bytes and line ends, pieces of three or more
characters kept with their tabs, UTF-16 read without its NUL bytes), up to 64 KB a file and 512 KB and 200 files in all (a file over 8 MB is counted, not read, and a scan that cannot read one fails), headers counted, within the 2 MB the request carries, so a key in it is still found (reported at line 0); a file
cut or left out there is counted in the summary, and the build fails like any scan that did not finish, unless
`VALYSTRUM_FAIL_ON_ERROR=false`. To scan such a change without that opt-out, leave the large binary files out with an exclude pathspec in
`VALYSTRUM_PATHS` (`:(exclude)*.pdf`, or `. :(exclude)models/`): what it leaves out is not read for secrets either. The lockfiles (`package-lock.json`, `yarn.lock`,
`pnpm-lock.yaml`, `poetry.lock`, `Gemfile.lock`, `go.sum`, `Cargo.lock`), which Valystrum never reads for secrets, are
left out by their exact name at the end of a path. A key moved into a lockfile, or past a binary file's cut, is not
read in its new place, and its old finding closes as a secret whose rotation Valystrum asks for. A request refused
with HTTP 413 is not scanned at all, the summary says so, and the build fails: a large text file added beside a key
brings that about, so only `VALYSTRUM_FAIL_ON_ERROR=false` lets it pass, and with it such a change.
A push build also sends, before its scan,
a small signed request with the repository and the branch (`lastScanOf`), and Valystrum answers with the last commit
of that branch it scanned; no code goes with it. A build run with `VALYSTRUM_DELETED_BRANCH` sends only the repository
and that branch. The SBOM upload sends the CycloneDX document the generators made (one generator's whole document, or
the components of several merged into one list), from which Valystrum keeps each component's name, version, ecosystem
(from its purl) and first licence. It also sends the source label, the asset name when `VALYSTRUM_ASSET` is set, and,
when `VALYSTRUM_COMPLETE` is `true`, `complete` with the commit's committer time (`committedAt`), the branch
(`branch`), the default branch (`defaultBranch`) and, only when you set `VALYSTRUM_SEQUENCE`, a run number
(`sequence`). Each request is signed with HMAC-SHA256 over
`"<unix seconds>.<body>"` under your CI secret, in the header `X-CS-Signature: t=<seconds>,v1=<hex>`; Valystrum
accepts a signature once and within five minutes, so every retry is signed afresh. The script retries on no answer,
408, 429 and 5xx (three attempts for the scan, four for the SBOM).

Never sent: the CI secret itself, other substitutions or variables (the comment token only when you set the comment
variables, see [Settings](#settings)), Google Cloud credentials, files the change did not touch, the repository's
history, or anything else in the workspace. Valystrum keeps no line of the diff. It scans the diff and the files and
keeps the scan record, the findings (a secret only as its masked preview, and under Data Security, Secrets also with
its location and a one-way fingerprint) and the SBOM's components. One exception: when Valystrum cannot finish closing
what a scan no longer finds, it keeps that scan's changed paths and the files it sent, encrypted with your
organisation's key, until the repository's next completed scan finishes the close and drops them. A repository that
is never scanned again keeps them.

## What the builds reach

The scan reaches `app.valystrum.io`, your repository's `origin` for the history and the target branch, and
`github.com` and `release-assets.githubusercontent.com` for jq (the scan's image has none; GitHub redirects the download
there).
The SBOM build reaches `app.valystrum.io`, `github.com` and `release-assets.githubusercontent.com` for jq when its image
has none, and the generators' own sources: your npm registry, the package index pip is set to, the Go module proxy and
sum.golang.org, or your Maven repositories. A private pool without internet access needs a route to each, or images
that already carry jq, and mirrors of the generators' sources.

Both configurations pull their images from Docker Hub (`buildpack-deps` for the scan, `node` for the SBOM), pinned by
digest. A private pool without internet access pulls them through a registry it reaches, such as an Artifact Registry
remote repository for Docker Hub, with the image's name changed and its digest kept.

## Troubleshooting

| Symptom | Cause |
|---|---|
| The build fails before the step with a Secret Manager error | The trigger's service account cannot read `valystrum-ci-secret` (step 2), the secret's name differs, or the Secret Manager API is not enabled in the project |
| `VALYSTRUM_REPO is empty` or `VALYSTRUM_SOURCE is empty` | The build has no `REPO_FULL_NAME` (it was not started by a trigger on a connected repository): set the variable in the step's `env` |
| `This is not a git checkout`, or `Base '...' is not in this clone` | The build's source holds no git history (a manual `gcloud builds submit` uploads files only: run the scan from a trigger on a connected repository), or the target branch could not be fetched from `origin`: the scan then compares with the previous commit and reads only the last commit's changes, so let the build fetch from your repository (step 7) |
| `No changes to scan.` | The diff is empty: nothing changed under `VALYSTRUM_PATHS`, or the change adds nothing to its base. The build passes whatever `VALYSTRUM_FAIL_ON_ERROR` says. An unreachable base ends here too when the clone holds only the commit built and cannot fetch from `origin`: nothing was checked, so let the build fetch from your repository (step 7) |
| `No branch named (VALYSTRUM_BRANCH)` | A build no branch or pull request trigger started: the scan gates the change but closes nothing in Valystrum |
| HTTP 401 `Invalid signature: sign with this repository's CI key` (the scan and the SBOM upload alike) | One answer for each of these, so it tells nobody which organisations exist or which repositories have a key. A wrong or rotated secret in `valystrum-ci-secret` (see Rotating the key in step 2), another repository's secret read under the same name in the same project (see One secret per repository in step 2), or a secret stored with a line break at its end: the step signs with the value exactly as Secret Manager holds it, so store it with `printf '%s'` as in step 2 (`echo` adds a line break) or, in the console, paste it without one. The organisation slug in `VALYSTRUM_SCAN_URL` or `VALYSTRUM_INGEST_URL` is wrong. Or there is no active key for this repository (there is no organisation-wide key to fall back on): step 1 was not run for it, its key was revoked, or the key names it differently from `REPO_FULL_NAME`, case included. The log does not print the name the build sent: add `echo "VALYSTRUM_REPO=$VALYSTRUM_REPO"` before the `exec` line of the scan's configuration to see it. A renamed repository: `PATCH /api/v1/<org>/pipeline/config/<keyId>` with `{"repo": "<new name>"}`, which keeps the secret and moves the old name's code findings to the new one (see [The branch](#the-branch)); then retire the old SBOM source (see [The SBOM upload](#the-sbom-upload)). If the new name ever had a key of its own, revoked or not, the rebind is refused with HTTP 409 (below) |
| HTTP 409 `<name> already has a CI key` on the `PATCH` | The new name had a key of its own, revoked or not. Use that key instead: issue it again in step 1, which gives a new secret (over the API, with `"regenerateSecret": true` for a key still live; a revoked one takes a repository slot again), store that secret in `valystrum-ci-secret`, and revoke the old name's key |
| HTTP 401 `Signature timestamp outside the five-minute window` | The build's clock is off by more than five minutes |
| HTTP 401 `Signature already used` | The same signed request reached Valystrum twice. Every attempt, retries included, signs afresh, so this comes from a manual replay, or from two triggers that fired for the same event in the same second with the same configuration: keep one |
| HTTP 400 `No valid components found in SBOM payload` | No component in the SBOM has both a name and a version, so nothing could be stored. The script's own 0-component check also counts components without a version |
| HTTP 403 `FeatureLocked` | The organisation is below the Gold plan |
| HTTP 403 `Organization is suspended` | Valystrum has suspended the organisation: scans and SBOM uploads are refused until it is reinstated. Contact your administrator |
| HTTP 413 | The scan's request is over 2 MB even without file contents (narrow it with `VALYSTRUM_PATHS`), or the SBOM is over 8 MB. A scan refused so checked nothing, and the build fails, unless `VALYSTRUM_FAIL_ON_ERROR` is false |
| HTTP 429 | More than 60 signed requests a minute to the scan URL for the organisation (a push build sends two: its question for the branch's last scanned commit, then the scan), or 30 SBOM uploads, counted only once a request's signature checks out; or more than 300 requests to the scan URL, or 150 SBOM requests, a minute from one address, signed or not (builds behind one NAT share an address). A refused question for the last scanned commit is not reported: the build compares with the previous commit (see [The branch](#the-branch)) |
| Every build warns `could not complete the scan (scan_error)` | The platform's scanner failed after it accepted the request |
| `jq is not installed, and jq 1.8.2 could not be fetched` | The build cannot reach github.com or release-assets.githubusercontent.com (a private pool without internet access): use an image with jq, see [What the builds reach](#what-the-builds-reach). Both builds fail on it (the scan passes only with `VALYSTRUM_FAIL_ON_ERROR=false`) |
| `No supported manifest found` or `0 components` | No manifest in `VALYSTRUM_PATH`, or the dependencies were not installed before the step |
| The build ends with status `TIMEOUT` | Cloud Build stops a build after 60 minutes unless the configuration sets `timeout`. An SBOM upload that gets no answer waits that long (the upload has no time limit of its own), and a very large repository's history fetch or a first Maven or Go generator run can too: set `timeout` at the top level of the configuration, up to 24 hours (`timeout: 7200s` for two), or a lower one so a hung upload fails sooner |
| `$'\r': command not found` | The script was committed with Windows line endings: commit `.valystrum/*.sh` with LF (`*.sh text eol=lf` in `.gitattributes`) |

## Updating

Releases follow semantic versioning. To update, copy the scripts of a newer release into `.valystrum/`, and move the
images' digests when you choose to; the rules the scan applies live in Valystrum and change with the platform, not
with these scripts. The scripts are written from one canonical copy in the Valystrum repository, which also serves
the GitLab, Azure Pipelines and AWS CodeBuild integrations, so a fix reaches all of them at once.

A build still on v1.0.0 keeps working with Valystrum v0.22.0, and what Valystrum decides reaches it too: a verdict or
an inline comment taking a finding off the gate, the Azure secret families, nested npm components read, a licence not
reported. What lives in the scripts does not. With v1.0.0, `VALYSTRUM_FAIL_ON_ERROR` is off by default, so a scan
that could not run or finish passes with a warning: set it to `true`. A push is compared with its previous commit only. A fork's
pull request is sent under its plain branch name, so a fork's `main` counts as your default branch. Renames are found at git's default similarity (half of the file kept),
and only inside `VALYSTRUM_PATHS` when it is set. A changed file whose path holds a non-ASCII character or a double
quote is not sent for code analysis. `VALYSTRUM_DELETED_BRANCH` and the comment variables are not read. Go modules
arrive without licences, and a merge of several ecosystems drops nested components. A complete SBOM upload carries no
commit time, so Valystrum orders it by its arrival. Copy both scripts and `examples/cloudbuild-security-scan.yaml`
from v2.0.0 or later to get these.

With Valystrum v0.27.0 and later, scripts from before this release close no Terraform finding: they send no list of a
changed Terraform file's directory, so no Terraform file counts as read. Their complete SBOM upload names no branch, so
it adds its components and removes none. Copy the scripts of this release, and add `VALYSTRUM_DEFAULT_BRANCH` and the
`VALYSTRUM_BRANCH` line to `cloudbuild-sbom.yaml` as the example has them, to close both again.
