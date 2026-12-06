#!/usr/bin/env bash
# Valystrum security scan for any CI system: leaked secrets, code analysis (SAST) and IaC checks on the files a change
# touches, with a pass or fail verdict for the merge. Licensed under the Apache License 2.0.
#
# Valystrum's GitLab CI/CD, Azure Pipelines, AWS CodeBuild and Google Cloud Build integrations all run this same
# script, unchanged. Set everything through the variables below and leave the script as it is, so an update is a
# plain copy of a newer release.
#
# Needs bash, git, curl, openssl and base64. jq is fetched when the machine has none (pinned and checked, below).
#
# Settings, all environment variables:
#   VALYSTRUM_SCAN_URL          required: https://app.valystrum.io/api/v1/<org>/pipeline/scan
#   VALYSTRUM_SECRET            required: the repository's CI secret (cs_wh_...)
#   VALYSTRUM_REPO              required: the repository exactly as its CI key in Valystrum names it
#   VALYSTRUM_BRANCH            the branch the change is on (a merge or pull request's source branch). Without it the
#                               scan still gates the merge, but closes nothing in Valystrum
#   VALYSTRUM_HEAD_REPO         set only for a fork's merge or pull request: the repository its branch comes from. The
#                               branch is then sent as <head repository>:<branch>, a name no branch of this repository
#                               can have, so a fork's branch never counts as one of the repository's own
#   VALYSTRUM_DELETED_BRANCH    a branch that was deleted, or whose merge or pull request was merged or closed: the
#                               script tells Valystrum, which lets go of what only that branch held, and scans nothing
#   VALYSTRUM_BASE              the commit or branch to compare with (default: without one, the branch's last commit
#                               Valystrum scanned when this commit descends from it, else the previous commit)
#   VALYSTRUM_COMMIT            the commit being scanned (default: HEAD)
#   VALYSTRUM_PR_NUMBER         the merge or pull request number, when there is one
#   VALYSTRUM_SEQUENCE          a number that only grows with each new CI run of the repository (the platform's run or
#                               build number); Valystrum orders a branch's scans by it
#   VALYSTRUM_DEFAULT_BRANCH    the repository's default branch (default: what the clone's origin names); a finding is
#                               decided on it once it has read the file
#   VALYSTRUM_REPOSITORY_PROVIDER
#   VALYSTRUM_REPOSITORY_ID     both or neither: where VALYSTRUM_REPO is hosted (github, gitlab, bitbucket or
#                               azure-devops) and that host's own id for it. Valystrum files the scan under that host's
#                               record of the repository, which the id confirms and never renames; an older Valystrum
#                               ignores them
#   VALYSTRUM_PATHS            space-separated pathspecs that narrow the diff, and so the secret scan
#   VALYSTRUM_SEND_FILES        true (default): send the changed files, which code analysis and the IaC checks need
#   VALYSTRUM_FAIL_ON_FINDINGS  true (default): exit 1 when the scan reports a critical or high finding
#   VALYSTRUM_FAIL_ON_ERROR     true (default): exit 1 when the scan could not run or did not finish, so nothing, or not
#                               everything, was checked. Only false lets the job pass then, with a warning, accepting
#                               that a change nobody checked goes through
#   VALYSTRUM_SCAN_TRIES        3 (default): how many times a scan goes whose code scanner was busy or timed out
#   VALYSTRUM_ANNOTATIONS       plain (default), or azure for Azure Pipelines log issues and a build summary
#   VALYSTRUM_OUT_DIR           where the outputs go (default: valystrum-reports)
#   VALYSTRUM_CODEQUALITY       also write a GitLab Code Quality report to this path
#   VALYSTRUM_JUNIT             also write a JUnit XML report to this path (AWS CodeBuild report groups)
#   VALYSTRUM_COMMENT_PROVIDER  gitlab or azure: Valystrum comments on the merge or pull request through that platform's
#                               API, one comment it updates on every push, with these four:
#   VALYSTRUM_COMMENT_TOKEN       a GitLab project access token, or Azure's System.AccessToken: used for this scan's
#                                 comment and never stored
#   VALYSTRUM_COMMENT_API         GitLab's API URL (CI_API_V4_URL), or Azure's collection URL (System.CollectionUri)
#   VALYSTRUM_COMMENT_PROJECT     GitLab's project id, or Azure's project name
#   VALYSTRUM_COMMENT_REPOSITORY  Azure's repository id
#
# Writes $VALYSTRUM_OUT_DIR/valystrum-scan.env (VALYSTRUM_PASSED, VALYSTRUM_FINDINGS, VALYSTRUM_SCAN_ID,
# VALYSTRUM_CHECKED: false, and VALYSTRUM_PASSED false, when the scan did not run or finish) and
# $VALYSTRUM_OUT_DIR/summary.md on every way out but a setting that is missing.
set -euo pipefail

WEBHOOK_URL="${VALYSTRUM_SCAN_URL:-}"
WEBHOOK_SECRET="${VALYSTRUM_SECRET:-}"
REPO="${VALYSTRUM_REPO:-}"
BRANCH="${VALYSTRUM_BRANCH:-}"
PATHS="${VALYSTRUM_PATHS:-}"
SEND_FILES="${VALYSTRUM_SEND_FILES:-true}"
FAIL_ON_FINDINGS="${VALYSTRUM_FAIL_ON_FINDINGS:-true}"
FAIL_ON_ERROR="${VALYSTRUM_FAIL_ON_ERROR:-true}"
SCAN_TRIES="${VALYSTRUM_SCAN_TRIES:-3}"
case "$SCAN_TRIES" in '' | *[!0-9]* | 0) SCAN_TRIES=3 ;; esac
ANNOTATIONS="${VALYSTRUM_ANNOTATIONS:-plain}"
PR_NUMBER="${VALYSTRUM_PR_NUMBER:-}"
case "$PR_NUMBER" in '' | *[!0-9]*) PR_NUMBER="" ;; esac
SEQUENCE="${VALYSTRUM_SEQUENCE:-}"
case "$SEQUENCE" in '' | *[!0-9]*) SEQUENCE="" ;; esac
DELETED_BRANCH="${VALYSTRUM_DELETED_BRANCH:-}"
# A fork's branch goes under a name no branch of the repository can have: git refuses a colon in a branch name.
if [ -n "${VALYSTRUM_HEAD_REPO:-}" ]; then
  [ -z "$BRANCH" ] || BRANCH="$VALYSTRUM_HEAD_REPO:$BRANCH"
  [ -z "$DELETED_BRANCH" ] || DELETED_BRANCH="$VALYSTRUM_HEAD_REPO:$DELETED_BRANCH"
fi

say_error() { if [ "$ANNOTATIONS" = "azure" ]; then echo "##vso[task.logissue type=error]$1"; else echo "ERROR: $1"; fi; }
say_warning() { if [ "$ANNOTATIONS" = "azure" ]; then echo "##vso[task.logissue type=warning]$1"; else echo "WARNING: $1"; fi; }

[ -n "$WEBHOOK_URL" ] || { say_error "VALYSTRUM_SCAN_URL is empty: set it to https://app.valystrum.io/api/v1/<org>/pipeline/scan."; exit 1; }
[ -n "$WEBHOOK_SECRET" ] || { say_error "VALYSTRUM_SECRET is empty: the pipeline could not read the repository's CI secret (check its name, and that this run may read it)."; exit 1; }
[ -n "$REPO" ] || { say_error "VALYSTRUM_REPO is empty: set it to the repository as its CI key in Valystrum names it."; exit 1; }

OUT_DIR="${VALYSTRUM_OUT_DIR:-valystrum-reports}"
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
# Not checked until a scan finishes: whatever way out comes first (an error, an abort), no earlier run's verdict stays.
printf 'VALYSTRUM_PASSED=false\nVALYSTRUM_FINDINGS=0\nVALYSTRUM_SCAN_ID=\nVALYSTRUM_CHECKED=false\n' > "$OUT_DIR/valystrum-scan.env"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
PAYLOAD="$TMP_DIR/valystrum-payload.json"
RESPONSE="$TMP_DIR/valystrum-response.json"
SUMMARY="$OUT_DIR/summary.md"
: > "$SUMMARY"
echo '{"findings":[]}' > "$TMP_DIR/none.json"

# A scan that could not run, or did not finish, fails the job: a change nobody checked must not pass as one that was.
# Only VALYSTRUM_FAIL_ON_ERROR=false lets it pass, with a warning. Says which in the log and the summary; returns 1 when
# the job fails. The outputs then read VALYSTRUM_CHECKED=false and VALYSTRUM_PASSED=false, whatever the opt-out.
CHECKED=true
# shellcheck disable=SC2016  # Markdown backticks, not a command
unchecked() { # what happened, and what it left unchecked
  CHECKED=false
  if [ "$FAIL_ON_ERROR" = "false" ]; then
    say_warning "$1. The job passes only because VALYSTRUM_FAIL_ON_ERROR is false: this change goes through unchecked."
    printf '\n**%s.** The job passes only because `VALYSTRUM_FAIL_ON_ERROR` is false: this change goes through unchecked.\n' "$1" >> "$SUMMARY"
    return 0
  fi
  say_error "$1. The job fails, so that a change nobody checked does not pass. To let it pass when the scan cannot run or finish, accepting that, set VALYSTRUM_FAIL_ON_ERROR to false (in the GitLab template the fail-on-error input, in the Azure one failOnError)."
  printf '\n**%s.** The job fails, so that a change nobody checked does not pass. `VALYSTRUM_FAIL_ON_ERROR=false` lets it pass when the scan cannot run or finish, accepting that.\n' "$1" >> "$SUMMARY"
  return 1
}
setup_failed() {
  say_error "$1"
  local rc=0
  unchecked "The scan did not run: nothing was checked" || rc=1
  printf 'VALYSTRUM_PASSED=false\nVALYSTRUM_FINDINGS=0\nVALYSTRUM_SCAN_ID=\nVALYSTRUM_CHECKED=false\n' > "$OUT_DIR/valystrum-scan.env"
  exit "$rc"
}

# ── jq ─────────────────────────────────────────────────────────────────────────────────────────────────────────────
# The one tool most CI images lack: fetched once when there is none, pinned by version and checked by SHA-256.
JQ_VERSION="1.8.2"
if ! command -v jq >/dev/null 2>&1; then
  case "$(uname -m)" in
    x86_64 | amd64) JQ_ASSET="jq-linux-amd64"; JQ_SHA256="b1c22172dd303f3be49e935aa56aa48a8b7a46e0bc838b4997d3bb451495870f" ;;
    aarch64 | arm64) JQ_ASSET="jq-linux-arm64"; JQ_SHA256="8b85c817833814ddca00a144c33705546355afccf0cf39b188f3cdb48b852309" ;;
    *) JQ_ASSET=""; JQ_SHA256="" ;;
  esac
  if [ -z "$JQ_ASSET" ] \
    || ! curl -fsSL --retry 3 --max-time 60 -o "$TMP_DIR/jq" "https://github.com/jqlang/jq/releases/download/jq-$JQ_VERSION/$JQ_ASSET" \
    || [ "$(openssl dgst -sha256 -r "$TMP_DIR/jq" | cut -d ' ' -f 1)" != "$JQ_SHA256" ]; then
    setup_failed "jq is not installed, and jq $JQ_VERSION could not be fetched and checked for this machine: install jq in the image."
  fi
  chmod +x "$TMP_DIR/jq"
  PATH="$TMP_DIR:$PATH"
fi

# ── A signed call beside the scan ──────────────────────────────────────────────────────────────────────────────────
# A branch's deletion and the commit of a branch's last scan: small requests to the same URL, signed as the scan is,
# with a fresh stamp on each attempt. Prints the answer of a 200; fails on anything else.
signed_call() {
  local attempt t sig code
  for attempt in 1 2 3; do
    : > "$TMP_DIR/call.json"
    t=$(date +%s)
    sig=$(printf '%s.%s' "$t" "$1" | openssl dgst -sha256 -hmac "$WEBHOOK_SECRET" | awk '{print $NF}')
    code=$(curl -sS --max-time 30 -o "$TMP_DIR/call.json" -w '%{http_code}' -X POST "$WEBHOOK_URL" \
      -H 'content-type: application/json' -H "x-cs-signature: t=$t,v1=$sig" --data-binary "$1") || code="000"
    case "$code" in 000|408|429|5??) ;; *) break ;; esac
    if [ "$attempt" -lt 3 ]; then sleep $((1 << (attempt - 1))); fi
  done
  [ "$code" = "200" ] && cat "$TMP_DIR/call.json"
}

# ── A deleted branch ───────────────────────────────────────────────────────────────────────────────────────────────
# Nothing to scan: Valystrum is told the branch is gone, so a finding only that branch held no longer stays open for it.
if [ -n "$DELETED_BRANCH" ]; then
  rm -f "$OUT_DIR/valystrum-scan.env"   # a deletion scans nothing and sets no verdict
  if [ "$DELETED_BRANCH" = "${VALYSTRUM_DEFAULT_BRANCH:-}" ]; then echo "$DELETED_BRANCH is the default branch: nothing to tell."; exit 0; fi
  # Told only when the answer says so: one JSON object with a numeric `findings`. An empty body, two documents or a
  # proxy's page told nothing (read whole with -s, so no jq version takes no input for an answer).
  if ANSWER=$(signed_call "$(jq -cn --arg repo "$REPO" --arg branch "$DELETED_BRANCH" '{repo: $repo, deletedBranch: $branch}')") \
    && TOLD=$(printf '%s' "$ANSWER" | jq -rs 'if length == 1 and (.[0] | type == "object") and (.[0].findings | type == "number") then .[0].findings else error("not told") end' 2>/dev/null); then
    echo "Valystrum was told $DELETED_BRANCH is gone: it no longer holds the $TOLD finding(s) it had read."
    exit 0
  fi
  if [ "$FAIL_ON_ERROR" = "false" ]; then say_warning "Valystrum could not be told that $DELETED_BRANCH is gone: its findings stay as they are."; exit 0; fi
  say_error "Valystrum could not be told that $DELETED_BRANCH is gone: its findings stay as they are. Run the job again; VALYSTRUM_FAIL_ON_ERROR=false lets it pass."
  exit 1
fi

# What the diff could not carry whole is said on every way out of the scan.
diff_notes() {
  [ "${CUT:-0}" = 0 ] || printf '\n_%s binary file(s) read only in part, or not at all: their printable text goes after the text files, up to 64 KB each and 512 KB and 200 files in all, so a key past that is not read._\n' "$CUT"
  [ -z "${SKIPPED_NOTE:-}" ] || printf '\n_%s_\n' "$SKIPPED_NOTE"
}

# ── Outputs ────────────────────────────────────────────────────────────────────────────────────────────────────────
# Written on every way out: the verdict as variables, the reports a platform shows natively, and the summary.
# NOT_RUN names why nothing (or not everything) was checked, so a report never shows a scan that did not run as clean.
NOT_RUN=""
# A code finding reads as the register titles it (D-66): a possible pattern match, with Valystrum's raise to critical
# named; in the log lines and (R-113) the Code Quality and JUnit reports alike. `m` makes the message fit where it goes.
SAID_DEF='def said(m): (if .kind == "sast" then "Possible: " else "" end) + (.message | m) + (if .kind == "sast" and .severity == "critical" then " (Valystrum raised it to critical)" else "" end);'
write_outputs() { # passed, findings, scan id, the answer to read findings from
  local passed="$1" answer="$4"
  [ "$CHECKED" = true ] || passed=false   # a scan that did not run or finish never reads as passed
  printf 'VALYSTRUM_PASSED=%s\nVALYSTRUM_FINDINGS=%s\nVALYSTRUM_SCAN_ID=%s\nVALYSTRUM_CHECKED=%s\n' "$passed" "$2" "$3" "$CHECKED" > "$OUT_DIR/valystrum-scan.env"
  jq -e '(.findings // []) | type == "array"' "$answer" >/dev/null 2>&1 || answer="$TMP_DIR/none.json"
  if [ -n "${VALYSTRUM_CODEQUALITY:-}" ]; then
    mkdir -p "$(dirname "$VALYSTRUM_CODEQUALITY")"
    jq "$SAID_DEF"'[(.findings // [])[] | {
          description: "\(.ruleId): \(said(tostring))",
          check_name: .ruleId,
          fingerprint: "\(.ruleId)|\(.file)|\(.line)",
          severity: ({critical: "blocker", high: "critical", medium: "major", low: "minor"}[.severity] // "info"),
          location: {path: .file, lines: {begin: ([(.line // 1), 1] | max)}}
        }]' "$answer" > "$VALYSTRUM_CODEQUALITY"
  fi
  if [ -n "${VALYSTRUM_JUNIT:-}" ]; then
    mkdir -p "$(dirname "$VALYSTRUM_JUNIT")"
    jq -r --arg notRun "$NOT_RUN" --arg caseName "${JUNIT_CASE:-Scan completed}" "$SAID_DEF"'
      def x: tostring | gsub("&"; "&amp;") | gsub("<"; "&lt;") | gsub(">"; "&gt;") | gsub("\""; "&quot;");
      (.findings // []) as $f
      | "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
        "<testsuites><testsuite name=\"Valystrum security scan\" tests=\"\(($f | length) + 1)\" failures=\"\($f | length)\" errors=\"\(if $notRun == "" then 0 else 1 end)\">",
        (if $notRun == "" then "<testcase classname=\"valystrum\" name=\"\($caseName | x)\"/>"
         else "<testcase classname=\"valystrum\" name=\"\($caseName | x)\"><error message=\"\($notRun | x)\"/></testcase>" end),
        ($f[] | "<testcase classname=\"\(.file | x)\" name=\"\(.ruleId | x) at \(.file | x):\(.line | x)\"><failure type=\"\(.severity | x)\" message=\"\(said(tostring) | x)\">\(.severity | x): \(said(tostring) | x)</failure></testcase>"),
        "</testsuite></testsuites>"' "$answer" > "$VALYSTRUM_JUNIT"
  fi
  if [ "$ANNOTATIONS" = "azure" ]; then
    echo "##vso[task.setvariable variable=VALYSTRUM_PASSED]$passed"
    echo "##vso[task.setvariable variable=VALYSTRUM_FINDINGS]$2"
    echo "##vso[task.setvariable variable=VALYSTRUM_SCAN_ID]$3"
    echo "##vso[task.setvariable variable=VALYSTRUM_CHECKED]$CHECKED"
    if [ -s "$SUMMARY" ]; then echo "##vso[task.uploadsummary]$SUMMARY"; fi
  fi
  # Not on Azure Pipelines, which shows the summary uploaded above and reads a log command anywhere in a log line.
  if [ -s "$SUMMARY" ] && [ "$ANNOTATIONS" != "azure" ]; then cat "$SUMMARY"; fi
}

# ── The change's diff ──────────────────────────────────────────────────────────────────────────────────────────────
git rev-parse --git-dir >/dev/null 2>&1 || { say_error "This is not a git checkout: run the scan in the repository's working copy."; exit 1; }

# A shallow clone has no base commit to diff against: the scan would see "no changes" on every run and report nothing.
SHALLOW=""
if [ "$(git rev-parse --is-shallow-repository)" = "true" ]; then
  echo "Shallow clone detected: fetching history so the diff has a base."
  git fetch --unshallow --quiet || git fetch --depth=50 --quiet || true
  [ "$(git rev-parse --is-shallow-repository)" != "true" ] || SHALLOW=1   # the history is still cut off
fi

COMMIT="${VALYSTRUM_COMMIT:-}"
[ -n "$COMMIT" ] || COMMIT="$(git rev-parse HEAD)"
BASE="${VALYSTRUM_BASE:-}"
MISSING=""
# A branch's first push has no previous commit: it is compared with where it leaves the default branch, when the clone
# can find that (below), else with the commit before, as any push without one.
NEW_BRANCH=""
case "$BASE" in 0000000000000000000000000000000000000000) BASE=""; NEW_BRANCH=1 ;; esac
if [ -n "$NEW_BRANCH" ]; then
  FROM="${VALYSTRUM_DEFAULT_BRANCH:-$(git symbolic-ref --short -q refs/remotes/origin/HEAD 2>/dev/null || true)}"; FROM="${FROM#origin/}"
  if [ -n "$FROM" ] && { git rev-parse -q --verify "refs/remotes/origin/$FROM^{commit}" >/dev/null 2>&1 \
      || git fetch --quiet origin "+refs/heads/$FROM:refs/remotes/origin/$FROM" 2>/dev/null; } \
    && MB=$(git merge-base "$COMMIT" "refs/remotes/origin/$FROM" 2>/dev/null); then
    BASE="$MB"
    echo "A new branch: comparing with $BASE, where it leaves $FROM."
  fi
fi
# No commit named before a push (Azure Pipelines, Cloud Build): the branch's last commit Valystrum scanned, when this
# commit descends from it, so a push of several commits is read whole, not its last commit alone.
if [ -z "$BASE" ] && [ -n "$BRANCH" ]; then
  LAST=$(signed_call "$(jq -cn --arg repo "$REPO" --arg branch "$BRANCH" '{repo: $repo, lastScanOf: $branch}')" | jq -r '.commitSha // ""' 2>/dev/null || true)
  case "$LAST" in '' | *[!0-9a-f]*) LAST="" ;; esac
  if [ -n "$LAST" ] && { git cat-file -e "$LAST^{commit}" 2>/dev/null || git fetch --quiet origin "$LAST" 2>/dev/null; } \
    && [ "$(git rev-parse "$LAST")" != "$(git rev-parse "$COMMIT")" ] && git merge-base --is-ancestor "$LAST" "$COMMIT" 2>/dev/null; then
    BASE="$LAST"
    echo "Comparing with $BASE, the last commit of $BRANCH that Valystrum scanned."
  fi
fi
# A branch name, or a commit the clone does not have yet: fetch it from the remote.
if [ -n "$BASE" ] && ! git cat-file -e "$BASE^{commit}" 2>/dev/null; then
  if git fetch --quiet origin "$BASE" 2>/dev/null; then BASE="$(git rev-parse FETCH_HEAD)"; fi
fi
# Last resort: the parent commit. Right for a single-commit push and never empty, which is what matters.
[ -n "$BASE" ] || BASE="$(git rev-parse -q --verify HEAD~1 || git rev-parse HEAD)"
if ! git cat-file -e "$BASE^{commit}" 2>/dev/null; then
  say_warning "Base '$BASE' is not in this clone; falling back to the previous commit (HEAD~1)."
  BASE="$(git rev-parse -q --verify HEAD~1 || git rev-parse HEAD)"
  MISSING=1
fi
# A clone whose history stays cut off (it could not be deepened) and holds neither the base nor, for the fallback, the
# commit before: no diff shows the change, so nothing would be checked. A repository's first commit has no parent and
# reads "No changes to scan" as before.
if [ -n "$SHALLOW" ] && { [ -n "$MISSING" ] || { [ "$BASE" = "$(git rev-parse HEAD)" ] && case "$(git cat-file commit HEAD)" in *$'\n'"parent "*) true ;; *) false ;; esac; }; }; then
  printf '### Valystrum Security Scan\n' > "$SUMMARY"
  RC=0
  unchecked "The scan did not run: the history needed to find the changed files is missing: use a full checkout (fetch-depth: 0 on GitHub, fetchDepth: 0 on Azure Pipelines, GIT_DEPTH: 0 on GitLab). Nothing was checked" || RC=1
  write_outputs false 0 "" "$TMP_DIR/none.json"
  exit "$RC"
fi

# ── Where the commit stands ────────────────────────────────────────────────────────────────────────────────────────
# Valystrum orders a branch's scans by the run's sequence, else by the commit's time, and lets the default branch
# decide a finding once a scan of it has read the file: send what the clone can tell.
COMMITTED_AT=""
COMMIT_TIME="$(git show -s --format=%ct "$COMMIT" 2>/dev/null || true)"
if [ -n "$COMMIT_TIME" ]; then
  # Capped at now: a commit dated in the future (a skewed clock) would outrank every later scan.
  if [ "$COMMIT_TIME" -gt "$(date +%s)" ]; then
    COMMITTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  else
    COMMITTED_AT="$(git show -s --format=%cI "$COMMIT")"
  fi
fi
DEFAULT_BRANCH="${VALYSTRUM_DEFAULT_BRANCH:-}"
if [ -z "$DEFAULT_BRANCH" ]; then
  DEFAULT_BRANCH="$(git symbolic-ref --short -q refs/remotes/origin/HEAD 2>/dev/null || true)"
  DEFAULT_BRANCH="${DEFAULT_BRANCH#origin/}"
fi
if [ -z "$DEFAULT_BRANCH" ]; then
  DEFAULT_BRANCH="$(GIT_TERMINAL_PROMPT=0 git ls-remote --symref origin HEAD 2>/dev/null | awk '$1 == "ref:" { sub("^refs/heads/", "", $2); print $2; exit }' || true)"
fi
[ -n "$DEFAULT_BRANCH" ] || say_warning "The repository's default branch is unknown (VALYSTRUM_DEFAULT_BRANCH): set it, so Valystrum knows which branch decides a finding."
# ── end of where the commit stands

echo "Diffing $BASE...HEAD"
DIFF="$TMP_DIR/valystrum.diff"
# Renames are found over the whole change at 30% similarity, so a file moved into or out of PATHS, or moved and much
# rewritten, keeps its findings; PATHS then keeps what it selects and both sides of each rename it touches. Paths are
# written as they are (core.quotePath off, -z lists), so one with a character git would quote is read too.
set --
# Pathspecs are read as written (`:(literal)` and `:(glob)` here), whatever the runner's environment says: under
# GIT_LITERAL_PATHSPECS an exclusion matches no file, and the diff would come out empty. Every diff names its paths
# from the repository's top (diff.relative off), whatever directory the scan runs in.
unset GIT_LITERAL_PATHSPECS GIT_GLOB_PATHSPECS GIT_NOGLOB_PATHSPECS GIT_ICASE_PATHSPECS
if [ -n "$PATHS" ]; then
  SELECTED=$'\n'
  # shellcheck disable=SC2086  # PATHS is an intentional word-split pathspec
  while IFS= read -r -d '' f; do SELECTED="$SELECTED$f"$'\n'; done < <(git -c diff.relative=false diff -z --name-only --no-renames "$BASE"...HEAD -- $PATHS)
  # shellcheck disable=SC2086  # as above
  set -- -- $PATHS
  while IFS= read -r -d '' status && IFS= read -r -d '' from && IFS= read -r -d '' to; do
    case "$SELECTED" in *$'\n'"$from"$'\n'* | *$'\n'"$to"$'\n'*) set -- "$@" ":(literal)$from" ":(literal)$to" ;; esac
  done < <(git -c diff.relative=false diff -z --name-status -M30% --diff-filter=R "$BASE"...HEAD)
fi
CHANGED=$(git -c diff.relative=false diff -z --name-only -M30% "$BASE"...HEAD "$@" | tr -cd '\0' | wc -c | tr -d ' ')
# The lockfiles stay out, which Valystrum never reads for secrets: by their exact name at the end of a path, as the
# secret rule skips them, so a file under a directory of that name is read.
[ $# -gt 0 ] || set -- --
for f in package-lock.json yarn.lock pnpm-lock.yaml poetry.lock Gemfile.lock go.sum Cargo.lock; do set -- "$@" ":(top,exclude,glob,icase)**/$f"; done
# 1. The text, as git reads it: --no-ext-diff, --no-textconv and --no-color, so no external diff tool, text conversion
# or colour; the prefixes, whatever diff.noprefix or diff.mnemonicPrefix say; --irreversible-delete, so a deleted file
# is its header alone. A file git takes for binary (a NUL byte in its first 8000 bytes, an attribute, a diff driver,
# core.bigFileThreshold) is a "Binary files differ" chunk, dropped here: 2 and 3 below read it.
git -c core.quotePath=false -c diff.relative=false diff --no-color --no-ext-diff --no-textconv --irreversible-delete --src-prefix=a/ --dst-prefix=b/ --unified=3 -M30% "$BASE"...HEAD "$@" \
  | LC_ALL=C tr '\000' '\001' | LC_ALL=C awk -v BINMODE=3 '
function flush(  i) { for (i = 1; i <= n; i++) print b[i]; n = 0 }
/^diff --git / { flush(); h = 1; skip = 0; b[++n] = $0; next }
skip { next }
h && /^Binary files / { n = 0; skip = 1; next }
h && /^@@/ { flush(); h = 0; print; next }
h { b[++n] = $0; next }
{ print }
END { flush() }' > "$DIFF"
# The files git took for binary, each judged by its committed blob, in one stream: a NUL byte in its first 8000 bytes
# makes it binary (3), else its text goes in 2 (binary only by an attribute, a driver or a size).
# The same pairs as 1 (renames at 30%), so a rename between a binary file and a text file has its new side read.
RAW=()
RAWP=()
while IFS= read -r -d '' meta && IFS= read -r -d '' f; do
  case "${meta##* }" in R*) IFS= read -r -d '' f ;; esac   # a rename: its new path follows
  RAW+=("$meta"); RAWP+=("$f")
done < <(git -c diff.relative=false diff -z --raw --no-abbrev -M30% "$BASE"...HEAD "$@")
LIST=()
i=0
while IFS= read -r -d '' rec; do
  meta=${RAW[$i]-}; p=${RAWP[$i]-}; i=$((i + 1))
  f=${rec#*$'\t'*$'\t'}
  [ -n "$f" ] || { IFS= read -r -d '' f && IFS= read -r -d '' f; }   # a rename: its two paths follow, the new one last
  case "$rec" in -$'\t'-$'\t'*) ;; *) continue ;; esac
  mode=${meta#:* }; mode=${mode%% *}; sha=${meta% *}; sha=${sha##* }
  case "${meta##* }:$mode" in D:* | *:160000) continue ;; esac   # deleted, or a submodule: nothing to read
  [ "$p" = "$f" ] || sha=0000000000000000000000000000000000000000   # the two lists out of step: no blob, so the file goes as text (2)
  LIST+=("$f")
  printf '%s\n' "$sha"
done < <(git -c diff.relative=false diff -z --numstat --no-textconv -M30% "$BASE"...HEAD "$@") > "$DIFF.shas"
# A binary blob's text, framed by the sizes cat-file gives, NUL bytes made \001 and \001 bytes \002 so the two stay
# apart: split at NUL bytes and line ends, each other run of unprintable bytes made one space, every piece of 3 or more
# characters kept with its line (UTF-16, a byte-order mark or a NUL at every second byte, loses its NUL bytes first);
# at most 64 KB a file, written to $DIFF.runs after a line "=<bytes> <whole|cut|none>". A long line is read in slices
# of 64 KB (a key across a slice's edge is not found), so no byte shape takes the awk past a bounded memory; a blob too
# large to read (?TOOBIG below) is a cut file with no text.
RUNS_AWK='
function emit(line,   i, n, m, j, s, t, part, frag, o, L) {
  if (c) return
  L = length(line)
  if (L > 65536) { for (o = 1; o <= L && !c; o += 65536) emit(substr(line, o, 65536)); return }
  if (u) gsub(/\001+/, "", line)   # a run of NUL bytes is one match (gawk on Git Bash pays by the match)
  n = split(line, part, /\001+/)
  for (i = 1; i <= n; i++) {
    if (part[i] == "") continue
    m = split(part[i], frag, /[^\t -~]+/); s = ""
    for (j = 1; j <= m; j++) { t = frag[j]; gsub(/[ \t]/, "", t); if (length(t) >= 3) s = s (s == "" ? "" : " ") frag[j] }
    if (s == "") continue
    if (w + length(s) + 2 > cap) { c = 1; return }
    r[++nr] = "+" s; w += length(s) + 2
  }
}
function decide(  i, s, L, e, o) {
  if (!z) { d = "txt"; return }
  d = "bin"; s = ""
  for (i = 1; i <= nbuf && length(s) < 512; i++) s = s buf[i] "\n"
  s = substr(s, 1, 512); L = length(s); e = 0; o = 0
  for (i = 1; i <= L; i++) if (substr(s, i, 1) == "\001") { if (i % 2) o++; else e++ }
  u = s ~ /^(\377\376|\376\377)/ || (L >= 6 && (e >= 0.9 * int(L / 2) || o >= 0.9 * int(L / 2)))
  for (i = 1; i <= nbuf; i++) emit(buf[i])
}
function done(  i) {
  if (d == "") decide()
  if (d != "bin") { print "text"; return }
  print "=" w " " (c ? "cut" : w ? "whole" : "none") > out
  for (i = 1; i <= nr; i++) print r[i] > out
  print "binary"
}
BEGIN { out = ENVIRON["RUNS_OUT"]; FS = "\n" }
left == 0 {
  split($0, h, " "); left = h[2] == "missing" ? 0 : h[3] + 1
  d = ""; z = 0; seen = 0; nbuf = 0; u = 0; c = 0; w = 0; nr = 0
  if (h[1] == "?TOOBIG") { d = "bin"; c = 1 }
  if (left == 0) done()
  next
}
{
  left -= length($0) + 1
  if (d == "") {
    if (seen < 8000 && index(substr($0, 1, 8000 - seen), "\001")) z = 1
    buf[++nbuf] = $0; seen += length($0) + 1
    if (seen >= 8000) decide()
  } else if (d == "bin") emit($0)
  if (left == 0) done()
}'
# A blob over 8 MB is not read: a NUL in its first 8000 bytes makes it a cut binary file with no text (?TOOBIG), else its
# text goes in 2. Every file listed must come back from the reading, or the scan stops here, failed, never passing a
# change it did not read.
while read -r sha type size; do
  if [ "$type" = blob ] && [ "$size" -gt "${VALYSTRUM_BINARY_READ_MAX:-8388608}" ]; then
    n=$(git cat-file blob "$sha" 2>/dev/null | head -c 8000 | LC_ALL=C tr -cd '\000' | wc -c | tr -d ' ') || true
    if [ "${n:-0}" != 0 ]; then sha="?TOOBIG"; else sha=0000000000000000000000000000000000000000; fi   # git reads neither as a ref name
  fi
  printf '%s\n' "$sha"
done < <(git cat-file --batch-check < "$DIFF.shas") > "$DIFF.read"
: > "$DIFF.status"
[ "${#LIST[@]}" = 0 ] || git cat-file --batch < "$DIFF.read" | LC_ALL=C tr '\000\001' '\001\002' | RUNS_OUT="$DIFF.runs" LC_ALL=C awk -v BINMODE=3 -v cap=65536 "$RUNS_AWK" > "$DIFF.status" || : > "$DIFF.status"
TEXTS=()
i=0
while IFS= read -r st; do
  f=${LIST[$i]}; i=$((i + 1))
  if [ "$st" = text ]; then TEXTS+=(":(top,literal)$f"); continue; fi
  # Its header as git writes it: the name quoted only where it holds a line end.
  case "$f" in
    *$'\n'* | *$'\r'*) q=${f//\\/\\\\}; q=${q//\"/\\\"}; q=${q//$'\n'/\\n}; q=${q//$'\r'/\\r}; printf 'diff --git "a/%s" "b/%s"\n' "$q" "$q" ;;
    *) printf 'diff --git a/%s b/%s\n' "$f" "$f" ;;
  esac
done < "$DIFF.status" > "$DIFF.heads"
if [ "$i" != "${#LIST[@]}" ]; then
  printf '### Valystrum Security Scan\n\nThe scan did not finish: %s of the %s files git takes for binary could not be read, so the job fails rather than pass a change it did not read.\n' "$(( ${#LIST[@]} - i ))" "${#LIST[@]}" >> "${SUMMARY:-${GITHUB_STEP_SUMMARY:-/dev/null}}"
  echo "Valystrum could not read $(( ${#LIST[@]} - i )) of the ${#LIST[@]} files git takes for binary: the scan did not finish." >&2
  exit 1
fi
# 2. The text of a file binary only by an attribute, a diff driver or core.bigFileThreshold (--text), 50 files and
# 16,000 characters of paths at most to a call, so no command line comes near a platform's limit.
i=0
while [ "$i" -lt "${#TEXTS[@]}" ]; do
  BATCH=(); LEN=0
  while [ "$i" -lt "${#TEXTS[@]}" ] && [ "${#BATCH[@]}" -lt 50 ] && { [ "${#BATCH[@]}" = 0 ] || [ $((LEN + ${#TEXTS[$i]} + 1)) -le 16000 ]; }; do
    BATCH+=("${TEXTS[$i]}"); LEN=$((LEN + ${#TEXTS[$i]} + 1)); i=$((i + 1))
  done
  git -c core.quotePath=false -c diff.relative=false diff --no-color --no-ext-diff --text --no-textconv --irreversible-delete --src-prefix=a/ --dst-prefix=b/ --unified=3 -M30% "$BASE"...HEAD -- "${BATCH[@]}" >> "$DIFF"
done
# 3. The binary files' text, after all the text: their headers counted, at most 200 files and 512 KB in all, within
# the room the text leaves under the 2 MB the request may carry; a file of under 4 KB of text goes whole from 64 KB of
# its own, so many large files cannot crowd out the small ones. A file read in part, or not at all, is counted.
CUT=0
[ ! -s "$DIFF.heads" ] || CUT=$(RUNS_HEADS="$DIFF.heads" RUNS_DIFF="$DIFF" LC_ALL=C awk -v BINMODE=3 -v room=$((1536 * 1024 - 64 * 1024 - $(wc -c < "$DIFF" | tr -d ' '))) '
BEGIN { heads = ENVIRON["RUNS_HEADS"]; out = ENVIRON["RUNS_DIFF"]; cap = room > 512 * 1024 ? 512 * 1024 : room; small = 65536
  hunk["whole"] = "@@ the printable runs of a binary file, no line numbers @@"
  hunk["cut"] = "@@ the printable runs of a binary file, cut, no line numbers @@"
  hunk["none"] = "@@ the printable runs of a binary file, none, no line numbers @@" }
/^=/ {
  if ((getline head < heads) <= 0) head = ""
  split(substr($0, 2), a, " "); bytes = a[1] + 0; state = a[2]; on = 0
  cost = length(head) + 1 + length(hunk["cut"]) + 1
  if (state != "cut" && bytes < 4096 && cost + bytes <= small && cost + bytes <= room) {
    print head >> out; print hunk[state] >> out; small -= cost + bytes; room -= cost + bytes; on = 2; next
  }
  if (++files > 200 || cost > cap || cost > room) { cut++; next }
  if (state == "cut" || cost + bytes > cap || cost + bytes > room) { state = "cut"; cut++ }
  print head >> out; print hunk[state] >> out; cap -= cost; room -= cost; on = 1
  next
}
on == 2 { print >> out; next }
on { if (length($0) + 1 > cap || length($0) + 1 > room) { on = 0; next } print >> out; cap -= length($0) + 1; room -= length($0) + 1 }
END { print cut + 0 }' "$DIFF.runs")
# ── end of the change's diff
echo "$CHANGED file(s) changed."
[ "$CUT" = 0 ] || say_warning "$CUT binary file(s) read only in part, or not at all (64 KB each, 512 KB and 200 files in all): a key past that is not read."
[ -n "$BRANCH" ] || say_warning "No branch named (VALYSTRUM_BRANCH): the scan gates this change, but closes nothing in Valystrum."

if [ ! -s "$DIFF" ]; then
  echo "No changes to scan."
  # D-48 (v0.41.1): nothing was sent, so nothing was checked: the job passes, and the outputs say so (the JUnit report too).
  CHECKED=false
  JUNIT_CASE="Nothing to scan"
  # shellcheck disable=SC2016  # Markdown backticks, not a command
  { printf '### Valystrum Security Scan\n\nNo changes to scan: nothing was checked, so `VALYSTRUM_CHECKED` reads false. With `VALYSTRUM_PATHS` set, no changed file is inside them.\n'; diff_notes; } > "$SUMMARY"
  write_outputs false 0 "" "$TMP_DIR/none.json"
  exit 0
fi

# ── Changed file contents ──────────────────────────────────────────────────────────────────────────────────────────
# SAST parses whole files; a unified diff carries only hunks. Without these the platform checks secrets only and says
# so. The caps mirror the server's: 300 files, 512,000 bytes each (the code scanner's own cap, so it never drops a file
# sent), 2 MB total body. A file left out by them is named in the log and the summary: its code and IaC go unanalysed.
FILES_JSON="$TMP_DIR/valystrum-files.json"
echo "[]" > "$FILES_JSON"
MODULES_JSON="$TMP_DIR/valystrum-modules.json"
echo "{}" > "$MODULES_JSON"

if [ "$SEND_FILES" = "true" ]; then
  # Deleted files have no content to scan; skip them (status filter ACMR).
  git -c diff.relative=false diff -z --name-only --diff-filter=ACMR "$BASE"...HEAD > "$TMP_DIR/changed-list.txt" || true
  cp "$TMP_DIR/changed-list.txt" "$TMP_DIR/file-list.txt"
  # Trivy evaluates a Terraform module whole, so every Terraform file of each directory a changed one is in goes too,
  # after the changed files and within the same caps, with that directory's list: Valystrum counts a Terraform file
  # read only when its whole directory arrived.
  : > "$TMP_DIR/modules.ndjson"
  DIRS=$'\n'
  while IFS= read -r -d '' f; do
    case "$f" in *.tf | *.tf.json) ;; *) continue ;; esac
    d="${f%/*}"; [ "$d" = "$f" ] && d="."
    case "$DIRS" in *$'\n'"$d"$'\n'*) continue ;; esac
    DIRS="$DIRS$d"$'\n'
    while IFS= read -r -d '' m; do
      m="${m#./}"; m="${m#./}"  # find ./. names ././main.tf
      printf '%s\0' "$m" >> "$TMP_DIR/file-list.txt"
      jq -n --arg dir "$d" --arg path "$m" '{dir: $dir, path: $path}' >> "$TMP_DIR/modules.ndjson"
    done < <(find "./$d" -maxdepth 1 -type f \( -name '*.tf' -o -name '*.tf.json' -o -name '*.tfvars' -o -name '*.tfvars.json' \) -print0)
  done < "$TMP_DIR/changed-list.txt"
  jq -s 'reduce .[] as $e ({}; .[$e.dir] += [$e.path])' "$TMP_DIR/modules.ndjson" > "$MODULES_JSON"

  BUDGET=$((1500 * 1024))   # leave headroom under the 2 MB body cap for the diff
  USED=0
  COUNT=0
  SKIPPED=0
  SENT=$'\n'
  : > "$TMP_DIR/files.ndjson"
  : > "$TMP_DIR/skipped.ndjson"
  skip() { SKIPPED=$((SKIPPED+1)); jq -n --arg path "$1" '$path' >> "$TMP_DIR/skipped.ndjson"; }

  while IFS= read -r -d '' f; do
    [ -z "$f" ] && continue
    [ -f "$f" ] || continue
    case "$SENT" in *$'\n'"$f"$'\n'*) continue ;; esac
    SENT="$SENT$f"$'\n'
    [ "$COUNT" -ge 300 ] && { skip "$f"; continue; }

    SIZE=$(wc -c < "$f" | tr -d ' ')
    if [ "$SIZE" -gt 512000 ] || [ $((USED + SIZE)) -gt "$BUDGET" ]; then
      skip "$f"; continue
    fi
    # Binary files break JSON encoding and mean nothing to the scanners. An empty file is text (an empty main.tf).
    if [ "$SIZE" -eq 0 ] || LC_ALL=C grep -qI . "$f" 2>/dev/null; then
      # Measured as sent: jq makes each byte that is not UTF-8 a U+FFFD of three, and the code scanner counts those.
      SIZE=$(jq -Rrs 'utf8bytelength' "$f")
      if [ "$SIZE" -gt 512000 ] || [ $((USED + SIZE)) -gt "$BUDGET" ]; then skip "$f"; continue; fi
      jq -Rn --arg path "$f" --rawfile content "$f" '{path: $path, content: $content}' \
        >> "$TMP_DIR/files.ndjson"
      USED=$((USED + SIZE)); COUNT=$((COUNT+1))
    fi
  done < "$TMP_DIR/file-list.txt"

  if [ -s "$TMP_DIR/files.ndjson" ]; then
    jq -s '.' "$TMP_DIR/files.ndjson" > "$FILES_JSON"
  fi
  echo "Sending $COUNT file(s) for code analysis$([ "$SKIPPED" -gt 0 ] && echo ", $SKIPPED skipped (size/binary/cap)")."
  if [ "$SKIPPED" -gt 0 ]; then
    # Each name one line in the log (no log command starts in it), one code span in the summary; 20 named at most.
    skipped_names() {
      jq -rs --arg md "$1" 'def safe: tostring | gsub("[\r\n]+"; " ") | gsub("[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]"; "?") | gsub("##(?=vso\\[|\\[)"; "#%23") | gsub("::"; ":%3A");
             def code: tostring | gsub("\\|"; "\\|") | . as $t | ("`" * (([$t | scan("`+") | length] | max // 0) + 1)) as $f | "\($f) \($t) \($f)";
             (.[:20] | map(safe | if $md == "" then . else code end) | join(", ")) + (if length > 20 then ", and \(length - 20) more" else "" end)' "$TMP_DIR/skipped.ndjson"
    }
    WHY_SKIPPED="file(s) not sent, so their code and IaC were not analysed (each over 512,000 bytes, or past the 300 files or about 1.5 MB of contents one scan carries; their diff is still read for secrets)"
    say_warning "$SKIPPED $WHY_SKIPPED: $(skipped_names "")"
    SKIPPED_NOTE="$SKIPPED $WHY_SKIPPED: $(skipped_names md)."
  fi
else
  echo "VALYSTRUM_SEND_FILES is false: only secrets will be scanned (code analysis and IaC checks need the files)."
fi

# ── Signed request ─────────────────────────────────────────────────────────────────────────────────────────────────
# base64 via file, not --arg: one argv string is capped at 128 KB on Linux (E2BIG).
base64 -w0 < "$DIFF" > "$DIFF.b64" 2>/dev/null || base64 < "$DIFF" | tr -d '\n' > "$DIFF.b64"

jq -n \
  --arg repo "$REPO" \
  --arg branch "$BRANCH" \
  --arg commitSha "$COMMIT" \
  --rawfile diff "$DIFF.b64" \
  --argjson prNumber "${PR_NUMBER:-null}" \
  --arg committedAt "$COMMITTED_AT" \
  --arg defaultBranch "$DEFAULT_BRANCH" \
  --argjson sequence "${SEQUENCE:-null}" \
  --slurpfile files "$FILES_JSON" \
  --slurpfile modules "$MODULES_JSON" \
  '{repo: $repo, commitSha: $commitSha, diff: $diff, files: $files[0]}
   + (if ($modules[0] | length) == 0 then {} else {modules: $modules[0]} end)
   + (if $branch == "" then {} else {branch: $branch} end)
   + (if $prNumber == null then {} else {prNumber: $prNumber} end)
   + ($ENV | if (.VALYSTRUM_COMMENT_PROVIDER // "") == "" or (.VALYSTRUM_COMMENT_TOKEN // "") == "" or $prNumber == null then {}
      else {prComment: ({provider: .VALYSTRUM_COMMENT_PROVIDER, token: .VALYSTRUM_COMMENT_TOKEN, apiUrl: (.VALYSTRUM_COMMENT_API // ""),
        project: (.VALYSTRUM_COMMENT_PROJECT // "")} + (if (.VALYSTRUM_COMMENT_REPOSITORY // "") == "" then {} else {repository: .VALYSTRUM_COMMENT_REPOSITORY} end))} end)
   + ($ENV | if (.VALYSTRUM_REPOSITORY_PROVIDER // "") == "" or (.VALYSTRUM_REPOSITORY_ID // "") == "" then {}
      else {repositoryProvider: .VALYSTRUM_REPOSITORY_PROVIDER, repositoryId: .VALYSTRUM_REPOSITORY_ID} end)
   + (if $committedAt == "" then {} else {committedAt: $committedAt} end)
   + (if $defaultBranch == "" then {} else {defaultBranch: $defaultBranch} end)
   + (if $sequence == null then {} else {sequence: $sequence} end)' \
  > "$PAYLOAD"

BYTES=$(wc -c < "$PAYLOAD" | tr -d ' ')
WITHHELD=""
if [ "$BYTES" -gt $((2 * 1024 * 1024)) ]; then
  say_warning "Payload is ${BYTES} bytes (over the 2 MB cap); sending without file contents, so only secrets will be scanned."
  jq 'del(.files)' "$PAYLOAD" > "$PAYLOAD.tmp" && mv "$PAYLOAD.tmp" "$PAYLOAD"
  # Code analysis and the IaC checks are switched off for the whole change: a scan that did not finish (below).
  [ "${COUNT:-0}" = 0 ] || WITHHELD="$COUNT"
fi

send_scan() {
# Stamped HMAC-SHA256: the digest covers "<unix seconds>.<body>",
# over the exact bytes curl sends (--data-binary is verbatim). The platform
# accepts a stamp within five minutes and once, so every attempt signs
# afresh: a resent signature is refused as already used. The pause between
# attempts is at least a second, so each attempt carries a new stamp.
for ATTEMPT in 1 2 3; do
  : > "$RESPONSE"  # curl leaves -o untouched when nothing answers: no earlier attempt's body in the error
  T=$(date +%s)
  SIGNATURE=$( { printf '%s.' "$T"; cat "$PAYLOAD"; } | openssl dgst -sha256 -hmac "$WEBHOOK_SECRET" | awk '{print $NF}')
  CODE=$(curl -sS --max-time 120 \
    -o "$RESPONSE" -w '%{http_code}' \
    -X POST "$WEBHOOK_URL" \
    -H 'content-type: application/json' \
    -H "x-cs-signature: t=$T,v1=$SIGNATURE" \
    --data-binary @"$PAYLOAD") || CODE="000"
  # Retried as curl's own retry did: no answer, 408, 429 and 5xx.
  case "$CODE" in 000|408|429|5??) ;; *) break ;; esac
  if [ "$ATTEMPT" -lt 3 ]; then sleep $((1 << (ATTEMPT - 1))); fi
done
}
# The code scanner serves every organisation from two slots, and answers an organisation's second scan at once with
# `timeout`: a scan whose files it timed out on (busy, or slow) goes again, at most VALYSTRUM_SCAN_TRIES tries (3), 15
# to 25 seconds apart. One request does the secret scan and code analysis, so the whole request goes again, and each
# try is a scan of its own in Valystrum. A `timeout` on the last try is a scan that did not finish (below).
SCAN_TRY=1
send_scan
while [ "$CODE" = 200 ] && [ "$SCAN_TRY" -lt "$SCAN_TRIES" ] && [ "$(jq -r '(.files // []) | length' "$PAYLOAD")" -gt 0 ] \
  && jq -se 'length == 1 and .[0].scanned.sastStatus == "timeout"' "$RESPONSE" >/dev/null 2>&1; do
  WAIT=$((15 + RANDOM % 11))
  echo "Valystrum's code scanner was busy or timed out (try $SCAN_TRY of $SCAN_TRIES): retrying the whole scan in $WAIT s."
  sleep "$WAIT"
  SCAN_TRY=$((SCAN_TRY + 1))
  send_scan
done

if [ "$CODE" != "200" ]; then
  NOT_RUN="the scan endpoint answered HTTP $CODE"
  # The body as one line of printable text, no log command a CI platform acts on (`##vso[`, `::`) left in it.
  say_error "Valystrum scan failed (HTTP $CODE): $(head -c 500 "$RESPONSE" 2>/dev/null | LC_ALL=C tr -c '[:print:]' '?' | sed 's/##/#%23/g; s/::/:%3A/g')"
  case "$CODE" in
    000) WHY="Valystrum could not be reached, or did not answer within 120 seconds, on each of three attempts" ;;
    413) WHY="the request was over the 2 MB Valystrum accepts (HTTP 413)" ;;
    5??) WHY="Valystrum answered HTTP $CODE on each of three attempts" ;;
    *) WHY="Valystrum refused the request (HTTP $CODE)" ;;
  esac
  printf '### Valystrum Security Scan\n' > "$SUMMARY"
  RC=0
  unchecked "The scan did not run: $WHY. Nothing was checked" || RC=1
  {
    # shellcheck disable=SC2016  # Markdown backticks, not a command
    [ "$CODE" != 413 ] || printf '\nA large text file in the change, most likely, took the request over 2 MB: narrow the scan with `VALYSTRUM_PATHS`.\n'
    diff_notes
  } >> "$SUMMARY"
  write_outputs false 0 "" "$TMP_DIR/none.json"
  exit "$RC"
fi

# ── A scan the platform could not complete ─────────────────────────────────────────────────────────────────────────
# A scanner fault after the request was accepted still answers 200, with `error` in the body: nothing was checked.
# Anything but one JSON object carrying a verdict is the same case: a proxy's page, an empty body, two documents, an
# object without a boolean `passed` and a list of `findings` (a sign-in page's JSON), one whose `scanned` or `checks`
# has the wrong shape, or one that lists `errors`. Read as nothing checked, never as a pass.
SCAN_ERROR="unreadable answer"
jq -se 'length == 1 and (.[0] | type == "object")' "$RESPONSE" >/dev/null 2>&1 \
  && SCAN_ERROR=$(jq -r '(.error // "") | if type == "string" then . else tojson end | gsub("[^A-Za-z0-9_ .,:()/-]"; "?") | .[:200]' "$RESPONSE")
[ -n "$SCAN_ERROR" ] || jq -e '(.passed | type == "boolean") and (.findings | type == "array") and all(.findings[]; type == "object")
  and (.scanned | type == "object") and (.scanned.checks | type == "array" and all(.[]; type == "string"))' \
  "$RESPONSE" >/dev/null 2>&1 || SCAN_ERROR="unreadable answer"
[ -n "$SCAN_ERROR" ] || jq -e '.errors == null or .errors == []' "$RESPONSE" >/dev/null 2>&1 || SCAN_ERROR="errors in the answer"
if [ -n "$SCAN_ERROR" ]; then
  NOT_RUN="the platform could not complete the scan ($SCAN_ERROR)"
  printf '### Valystrum Security Scan\n' > "$SUMMARY"
  RC=0
  unchecked "Valystrum could not complete the scan (\`$SCAN_ERROR\`): nothing was checked" || RC=1
  # The scan's id only from one JSON object, so no second document puts a line of its own in the outputs.
  write_outputs false 0 "$(jq -rs 'if length == 1 then (.[0].scanId? // "" | tostring | gsub("[^A-Za-z0-9_-]"; "")) else "" end' "$RESPONSE" 2>/dev/null || true)" "$TMP_DIR/none.json"
  exit "$RC"
fi

# The answer's shape is checked above: `passed` is a boolean, so `false` reads as a fail.
PASSED=$(jq -r '.passed' "$RESPONSE")
COUNT=$(jq  -r '.findings | length // 0' "$RESPONSE")
SCAN_ID=$(jq -r '.scanId // "" | tostring | gsub("[^A-Za-z0-9_-]"; "")' "$RESPONSE")
SAST_STATUS=$(jq -r '.scanned.sastStatus // "unknown" | tostring | gsub("[^A-Za-z0-9_-]"; "?")' "$RESPONSE")
SAST_FILES=$(jq -r '.scanned.sastFilesScanned // 0'    "$RESPONSE")

# ── A code and IaC scanner that did not finish the files sent ──────────────────────────────────────────────────────
# The files went, and anything but `ok` from the platform's scanner (it timed out, failed, is not configured, read none
# of them, or named no status) left code analysis, the IaC checks or both undone; `scanned.checks` names what did run,
# and what did still gates the merge. With no files sent, `no_files` is the answer and secrets alone are the check; an
# `ok` that names no check at all, with files sent, checked nothing either.
SENT=$(jq -r '(.files // []) | length' "$PAYLOAD")
CHECKS=$(jq -r '(.scanned.checks // ["secrets"]) | join(", ")' "$RESPONSE")
INCOMPLETE=""
case "$SAST_STATUS" in
  ok) if [ "$SENT" -gt 0 ] && [ -z "$CHECKS" ]; then INCOMPLETE="no_checks"; fi ;;
  *) if [ "$SENT" -gt 0 ]; then INCOMPLETE="${SAST_STATUS:-unknown}"; fi ;;
esac
[ -z "$INCOMPLETE" ] || NOT_RUN="the code and IaC scanner did not finish the files sent ($INCOMPLETE); checks that ran: $CHECKS"
[ -z "$WITHHELD" ] || NOT_RUN="the request was over 2 MB with the changed files, so they went without them; checks that ran: $CHECKS"
# D-48 (v0.41.1): lines of the change left unread for secrets (a file of the diff Valystrum could not read, a binary
# file read in part or not at all) leave it unchecked too, as a scanner that did not finish does.
UNREAD=$(jq -r '(.scanned.filesUnread // 0) | tostring | gsub("[^0-9]"; "?")' "$RESPONSE")
[ "$UNREAD" = 0 ] || NOT_RUN="${NOT_RUN:-Valystrum could not read $UNREAD file(s) of the diff, so their lines were not scanned for secrets}"
[ "$CUT" = 0 ] || NOT_RUN="${NOT_RUN:-$CUT binary file(s) were read only in part, or not at all, so a key past that was not read}"

# ── Summary ────────────────────────────────────────────────────────────────────────────────────────────────────────
{
  echo "### Valystrum Security Scan"
  echo ""
  if [ -n "$INCOMPLETE" ]; then
    echo "The code and IaC scanner did not finish the files sent (\`$INCOMPLETE\`). Checks that ran: $CHECKS."
  elif [ "$SAST_STATUS" = "ok" ]; then
    echo "Analysed **$SAST_FILES** file(s): SAST, secrets and IaC."
  else
    echo "Scanned the diff for secrets only. Code analysis and IaC checks: \`$SAST_STATUS\` (they need the changed files)."
  fi
  echo ""
  if [ "$COUNT" = "0" ]; then
    echo "No findings."
  else
    echo "| Severity | Rule | Location |"
    echo "|---|---|---|"
    # Each name is one code span: no markdown, link or mention in a committer's file name renders, and no pipe or newline
    # breaks the row.
    jq -r 'def safe: tostring | gsub("[\r\n]+"; " ") | gsub("[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]"; "?") | gsub("##(?=vso\\[|\\[)"; "#%23") | gsub("::"; ":%3A");
           def code: tostring | gsub("[\r\n]+"; " ") | gsub("\\|"; "\\|") | . as $t | ("`" * (([$t | scan("`+") | length] | max // 0) + 1)) as $f | "\($f) \($t) \($f)";
           .findings | sort_by(
             if .severity=="critical" then 0 elif .severity=="high" then 1
             elif .severity=="medium" then 2 else 3 end)
           | .[:20][] | "| \(.severity) | \(.ruleId | code) | \("\(.file | safe):\(.line)" | code) |"' "$RESPONSE"
    if [ "$COUNT" -gt 20 ]; then echo ""; echo "_...and $((COUNT - 20)) more._"; fi
  fi
  # A secret the change declared a test fixture is named here too, so its reviewer sees each declaration.
  FIXTURES=$(jq -r '.scanned.fixturesDeclared // 0' "$RESPONSE")
  if [ "$FIXTURES" != "0" ]; then
    # shellcheck disable=SC2016  # Markdown backticks, not a command
    printf '\n_%s secret(s) declared a test fixture by `valystrum:fixture-secret`: not blocking, written to the audit trail, recorded in the Valystrum register only where the whole file proves it. Check each is no real credential._\n' "$FIXTURES"
  fi
  diff_notes
  if [ -n "$SCAN_ID" ]; then echo ""; echo "_Scan ID: \`$SCAN_ID\`_"; fi
} > "$SUMMARY"
# The scanner that did not finish the files sent fails the job once the summary and the findings are out (below).
RC=0
[ -z "$INCOMPLETE" ] || unchecked "Valystrum's code and IaC scanner did not finish the files sent ($INCOMPLETE): only these checks ran: $CHECKS" || RC=1
[ -z "$WITHHELD" ] || unchecked "The changed files took the request over 2 MB, so their $WITHHELD file(s) went without contents and code analysis and the IaC checks did not run: only these checks ran: $CHECKS" || RC=1
[ "$UNREAD" = 0 ] || unchecked "Valystrum could not read $UNREAD file(s) of the diff, so their lines were not scanned for secrets" || RC=1
[ "$CUT" = 0 ] || unchecked "$CUT binary file(s) of the change were read only in part, or not at all (64 KB each, 512 KB and 200 files in all), so a key past that was not read" || RC=1
write_outputs "$PASSED" "$COUNT" "$SCAN_ID" "$RESPONSE"

# Each finding on its own line, in the platform's own form where it has one.
if [ "$ANNOTATIONS" = "azure" ]; then
  jq -r "$SAID_DEF"'def esc: tostring | gsub("%"; "%AZP25") | gsub(";"; "%3B") | gsub("\r"; "%0D") | gsub("\n"; "%0A") | gsub("]"; "%5D");
         def safe: tostring | gsub("[\r\n]+"; " ") | gsub("[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]"; "?") | gsub("##(?=vso\\[|\\[)"; "#%23") | gsub("::"; ":%3A");
         .findings[]? | "##vso[task.logissue type=\(if .severity == "critical" or .severity == "high" then "error" else "warning" end);sourcepath=\(.file | safe | esc);linenumber=\(.line | esc);code=\(.ruleId | esc)]\(.severity): \(said(safe))"' "$RESPONSE" || true
else
  # A committer's file name or a finding's message, wherever it is printed: one line, and no log command a CI platform
  # acts on (Azure Pipelines reads `##vso[` anywhere in a line) can start in it. A code finding reads as the register
  # titles it (D-66, SAID_DEF above).
  jq -r "$SAID_DEF"'def safe: tostring | gsub("[\r\n]+"; " ") | gsub("[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]"; "?") | gsub("##(?=vso\\[|\\[)"; "#%23") | gsub("::"; ":%3A");
         .findings[]? | "\(.severity | ascii_upcase) \(.ruleId) \(.file | safe):\(.line) \(said(safe))"' "$RESPONSE" || true
fi

if [ "$PASSED" != "true" ]; then
  say_error "Valystrum: $COUNT finding(s), including critical/high. See the summary above."
  [ "$FAIL_ON_FINDINGS" = "true" ] && exit 1
fi

# The scanner that did not finish the files sent (above), once the summary and the findings are out.
[ "$RC" = 0 ] || exit 1

echo "Scan complete: $COUNT finding(s), passed=$PASSED."
