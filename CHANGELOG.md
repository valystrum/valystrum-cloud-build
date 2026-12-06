# Changelog

Each release is a tag of this repository. Copy the scripts of the release you want into `.valystrum/` (see the
README's Quick start); to update, copy them again from a newer release.


## v2.0.0 (2026-12-06)

For Valystrum v0.22.0 and later.

- `VALYSTRUM_FAIL_ON_ERROR` is `true` by default (it was `false`), and the example build config sets it so: a scan
  that did not run or did not finish now fails the build. That is a request Valystrum refused (HTTP 413 over 2 MB
  included), no answer or a timeout, a 5xx after three attempts, an answer that says the scan could not be completed
  or cannot be read, a code and IaC scanner that did not finish the files sent, a build with no jq that cannot fetch
  one, and a branch deletion Valystrum could not be told of. The error says what happened, that nothing (or not
  everything) was checked, and how to opt out: `VALYSTRUM_FAIL_ON_ERROR=false` lets such a build pass with a warning,
  accepting that a change nobody checked goes through. A build config copied earlier that sets it to `false` keeps
  passing. A missing setting fails as before, and a change with nothing to scan passes as before.
- A change whose lines Valystrum could not all read for secrets (a file of the diff it could not read,
  `scanned.filesUnread`, or a binary file read only in part or not at all) counts as a scan that did not finish and
  fails the build the same way. A change with nothing to scan now writes `VALYSTRUM_PASSED=false` and
  `VALYSTRUM_CHECKED=false`: nothing was checked. The log states a code (SAST) finding as Valystrum's register titles
  it, "Possible:" before the rule's message, and says when Valystrum raised it to critical.
- A 200 that is not one JSON object carrying a verdict (a proxy's page, a body without a boolean `passed` and a list
  of `findings`, one that lists `errors`), a code and IaC scanner status other than `ok` for the files sent, and
  changed files that took the request over 2 MB and so went without their contents now count as a scan that did not
  finish. A file left out on its own (over 512,000 bytes, past 300 files or about 1.5 MB of contents) does not fail
  the build, but the log and the summary name it: its code and IaC are not analysed. `VALYSTRUM_PASSED` and the new
  `VALYSTRUM_CHECKED` read `false` whenever the scan did not run or finish, whatever `VALYSTRUM_FAIL_ON_ERROR` says. A
  branch deletion answered by anything but Valystrum's answer counts as not told.
- A scan whose code scanner was busy or timed out goes again, whole, at most three tries 15 to 25 seconds apart
  (each a scan of its own in Valystrum); a timeout on the third still fails the build. A clone whose history is cut
  off, so that no diff shows the change, now fails the build (use the full history) where it passed as "No changes to
  scan"; a repository's first commit still passes. The outputs read false until a scan finishes, whatever way the
  build ends. A file is measured as it is sent, in UTF-8, against the 512,000-byte cap. A refused request's answer
  reaches the log as one line, so it cannot issue a log command.
- With Valystrum v0.40.0 and later, a secret its line declares a test fixture (`valystrum:fixture-secret <reason>`)
  no longer fails the job, and the summary says how many the change declared.
  The diff is written in the one format Valystrum reads, with git's `a/` and `b/` prefixes whatever `diff.noprefix` or
  `diff.mnemonicPrefix` say (either skipped the whole scan), no colour, no external diff tool and no text conversion.
  A file git takes for binary only by a `.gitattributes` in the change (`-diff`, `binary`), a diff driver or the
  runner's `core.bigFileThreshold` is written again with `--text`, so no added line hides behind "Binary files
  differ". A binary file (a NUL byte in the first 8000 bytes of its committed content, git's own test) goes after the
  text files as its printable text, tabs and UTF-16 included, up to 64 KB a file and 512 KB and 200 files in all (a file over 8 MB is counted, not read, and a scan that cannot read one fails), its
  header counted, so a key in it is read, at line 0, and images and documents do not take the request over 2 MB; a
  file cut or left out there is counted in the summary. The lockfiles, which Valystrum never reads for secrets, are
  left out by their exact name at the end of a path, so a file under a directory of that name is read. A deleted file
  goes as its header alone, and paths are named from the repository's top whatever `diff.relative` says. A file name
  or a message in a finding no longer starts a log command, carries control or bidi characters, or breaks the
  summary's table, and the summary says when the request was over 2 MB and how many files of the diff Valystrum could
  not read. A copy of this script from before this release keeps the older behaviour until it is replaced.
- A change to one Terraform file also sends every other Terraform file of its directory (`*.tf`, `*.tf.json`,
  `*.tfvars`, `*.tfvars.json`), after the changed files and within the same caps, with the directory's file list.
  With Valystrum v0.27.0 and later, a Terraform finding closes only when its whole directory was read: a module sent
  in part no longer closes a finding it could not evaluate. A scan from an earlier release of this integration
  closes no Terraform finding, so update it.
- A complete SBOM carries the branch the run built and the repository's default branch (`VALYSTRUM_BRANCH` from `BRANCH_NAME`, and `VALYSTRUM_DEFAULT_BRANCH`, `main` in the example). With Valystrum
  v0.27.0 and later, only a run of the default branch removes components: a complete upload from another branch, or
  from an earlier release of this integration, adds its components, removes none, and the log says why.
- `valystrum-scan.sh`: a push is compared with the last commit of its branch that Valystrum scanned, when the pushed
  commit descends from it, so a push of several commits is read whole, a secret added and overwritten inside it
  included. Otherwise it is compared with the previous commit, as before.
- `valystrum-scan.sh`: renames are found over the whole change before `VALYSTRUM_PATHS` narrows it, and a file counts
  as renamed when at least 30% of it is kept, so a file moved into or out of the paths, or moved and largely rewritten,
  keeps its findings and verdicts. A path with a non-ASCII character or a double quote is read like any other.
- `examples/cloudbuild-security-scan.yaml`: a pull request from a fork is sent as `<fork owner>/<fork name>:<branch>`,
  so a fork's `main` never counts as your default branch. `VALYSTRUM_DELETED_BRANCH` tells Valystrum a branch is gone.
- With Valystrum v0.22.0 and later, a finding marked accepted risk or false positive in Valystrum no longer fails
  the build, and one silenced inline (`nosemgrep`, `trivy:ignore:<check>`) is reported as suppressed, does not fail it,
  and is recorded in Valystrum as an accepted risk naming the file, line and commit (README, What blocks a merge).
- The secret check also finds Azure storage account keys, Service Bus and Event Hubs shared access keys, SAS tokens and
  Azure DevOps personal access tokens, and a suspended organisation's scans are refused with 403 (Valystrum v0.22.0).
- A scan's answer no longer carries the id of the resource its blast radius matched, and its failing controls are
  only those linked to that resource (Valystrum v0.22.0).
- The SBOM upload sends, with a complete SBOM, the commit's time (Cloud Build numbers no builds). With Valystrum v0.22.0 and
  later, a complete upload from an older run that finishes after a newer one is ignored (the log says so) instead of
  putting the older set back.
- npm packages nested under another package are inventoried: `cyclonedx-npm` runs with `--flatten-components`, and a
  merge of several ecosystems reads nested components too.
- Go modules carry their licences: `cyclonedx-gomod` runs with `-licenses`. With Valystrum v0.22.0 and later, a
  component with no licence reported (Python's, read from a lock file) is shown as such and raises no finding.
- The scripts read two new optional settings, `VALYSTRUM_REPOSITORY_PROVIDER` (`github`, `gitlab`, `bitbucket` or
  `azure-devops`) and `VALYSTRUM_REPOSITORY_ID`, the host's own id for the repository, and send them both or neither
  (`repositoryProvider`, `repositoryId`). Cloud Build names no such id, so the example build configs set neither and
  nothing changes unless you set both. With Valystrum v0.50.0 and later the scan or the upload is then filed under the
  repository's record for that host; the id only confirms a record that already holds it under that name, and never
  renames one. An earlier Valystrum ignores both.
- The SBOM upload gives up after 120 seconds (10 to connect) instead of waiting on a stalled connection, and fetching
  jq after 60. The answer of a refused upload, and the note of the components Valystrum skipped, reach the log as one
  printable line, so neither can issue a log command.
- A Yarn or pnpm project gets an SBOM: beside a `yarn.lock` or a `pnpm-lock.yaml` (and no `package-lock.json`) the
  npm generator reads the `node_modules` the project's install left, so install first. With no `node_modules` (Yarn
  Plug'n'Play installs none) the step fails and says so; a pnpm workspace (`pnpm-workspace.yaml`) gives its root
  package's dependencies only, with a warning.
- The CycloneDX generators move to their newest majors, `@cyclonedx/cyclonedx-npm` 7.0.1 (it writes CycloneDX 1.7 by
  default) and `cyclonedx-bom` 9.0.2, each with its whole tree locked again by version and hash. Valystrum reads their
  SBOMs as before.
- The default images move to `node:26.14.0-trixie` and the current `buildpack-deps:trixie-scm`, each by digest.

## v1.0.0 (2026-10-29)

The first release, for Valystrum v0.21.0 and later.

- `valystrum-scan.sh` with `examples/cloudbuild-security-scan.yaml`: leaked secrets, code analysis (SAST) and IaC
  checks on a pull request's changed files, and the build failed on a critical or high finding.
- `valystrum-sbom.sh` with `examples/cloudbuild-sbom.yaml`: a CycloneDX SBOM made with the official CycloneDX
  generators (pinned, their dependencies locked by hash) and uploaded to your Valystrum software inventory, with
  `VALYSTRUM_COMPLETE` to remove what the SBOM no longer lists.
- The secret comes from Google Secret Manager.
