# Sourced by tlsfuzzer.sh (and its tests, transport-http/tests/tlsfuzzer_deal.rs and tlsfuzzer_lab.rs): the launcher's
# selection functions, tf_map, tf_entries, tf_glob, tf_reason, tf_args and tf_deal, and its grading: tf_tally, tf_probe_na,
# tf_probe_end, tf_checks_explained.
# Shell and jq only.
#
# tf_map <lab dir>: the JSON map from the test credentials upstream's entries name (tlslite-ng's tests/*.pem; `srv:` for
# --srv-key/--srv-cert) to the lab files minted per run in <lab dir> (never under CONFORMANCE_OUT, never committed).
# Upstream's own files are never used: they are expired, flagged CA, or (ML-DSA-65) issued by "O=Example CA" for
# serverAuth. ML-DSA-65 comes from busbar-conformance-mint, the rest from host openssl (tlsfuzzer.sh).
tf_map() {
  jq -n --arg s "$1" '{
  "tests/clientX509Key.pem": "\($s)/c-rsa.key", "tests/clientX509Cert.pem": "\($s)/c-rsa.pem",
  "tests/serverX509Key.pem": "\($s)/c-rsa.key", "tests/serverX509Cert.pem": "\($s)/c-rsa.pem",
  "tests/clientRSAPSSKey.pem": "\($s)/c-rsapss.key", "tests/clientRSAPSSCert.pem": "\($s)/c-rsapss.pem",
  "tests/serverECKey.pem": "\($s)/c-ec.key", "tests/serverECCert.pem": "\($s)/c-ec.pem",
  "tests/serverEd25519Key.pem": "\($s)/c-ed25519.key", "tests/serverEd25519Cert.pem": "\($s)/c-ed25519.pem",
  "tests/serverMldsa65Key.pem": "\($s)/c-mldsa65.key", "tests/serverMldsa65Cert.pem": "\($s)/c-mldsa65.pem",
  "srv:tests/serverX509Key.pem": "\($s)/s-rsa/key.pem", "srv:tests/serverX509Cert.pem": "\($s)/s-rsa/cert.pem"}'
}

# tf_entries <manifest> <table>: every test entry of upstream's tests/tlslite-ng.json, one per line:
# "<profile>\t<subject>\t<script>\t<arguments JSON>\t<its own upstream arguments, space-joined>", the subject from the
# table's profile rows. The arguments JSON is written as is (JSON text holds no raw tab or newline), never through
# @tsv, which doubles every backslash and so broke an argument holding a quote or \r\n; the own arguments keep @tsv's
# form, the form the table's entry rows are written in.
tf_entries() {
  jq -r --slurpfile a <(awk -F'\t' '$1 == "profile" { print "{\"p\":" $2 ",\"s\":\"" $3 "\"}" }' "$2") \
    'to_entries[] | .key as $p | ($a | map(select(.p == $p))[0].s) as $s | .value as $v
     | $v.tests[] | "\($p)\t\($s // "")\t\(.name)\t\(($v.common_arguments // []) + (.arguments // []) | tojson)\t\([(.arguments // []) | join(" ")] | @tsv)"' "$1"
}

# tf_reason <table> <map> <subject gaps> <profile> <subject> <script> <its upstream arguments or -> <arguments JSON>:
# the entry's NOT APPLICABLE or LAB GAP reason, or - when it runs. In order: the table's profile, script and entry rows;
# its argfile rows; a LAB GAP of the entry's subject (<subject gaps>: JSON {subject: reason}, a subject whose own
# credential could not be minted); a LAB GAP for a lab credential of the map that was not minted (its file is missing).
tf_reason() {
  local table=$1 map=$2 gaps=$3 p=$4 subj=$5 name=$6 own=$7 args=$8 why a lab
  why=$(awk -F'\t' -v p="$p" -v s="$name" -v o="$own" '($1 == "profile" && $2 == p && $3 == "-") || ($1 == "script" && $2 == s) || ($1 == "entry" && $2 == s && ($3 == "*" || $3 == p) && $4 == o) { print $5; exit }' "$table")
  [ -n "$why" ] || why=$(jq -r '.[]' <<< "$args" | while read -r a; do awk -F'\t' -v a="$a" '$1 == "argfile" && $2 == a { print $5; exit }' "$table"; done | head -1)
  [ -n "$why" ] || why=$(jq -r --arg s "$subj" '.[$s] // empty' <<< "$gaps")
  if [ -z "$why" ]; then
    while IFS=$'\t' read -r a lab; do
      [ -e "$lab" ] || { why="LAB GAP: the lab credential for $a ($lab) was not minted in this run"; break; }
    done < <(jq -r --argjson m "$map" '. as $v | range(0; length) as $i | select($i > 0 and ($v[$i - 1] | IN("-k", "-c"))) | $v[$i] | select($m[.] != null) | "\(.)\t\($m[.])"' <<< "$args")
  fi
  printf '%s\n' "${why:--}"
}

# tf_args <map> <overrides JSON [{flag, value}]> <arguments JSON>: the arguments a script runs with, as JSON: upstream's,
# minus -e/-x/-X/--exc (every probe runs) and -h/-p (the subject's), with each test credential mapped to its lab file and
# each `arg` override of the table applied (a value of - drops a valueless flag; + adds one, once). A credential the
# map lacks is refused (exit 5, named on stderr): upstream's file is never passed through.
tf_args() {
  jq -c --argjson m "$1" --argjson o "$2" 'reduce .[] as $a ({out: [], skip: false, prev: null};
      if .skip then .skip = false
      elif ($a | IN("-e", "-x", "-X", "--exc", "-h", "-p")) then .skip = true
      elif ($o | map(.flag) | index($a)) != null then (if ($o[] | select(.flag == $a) | .value) | IN("-", "+") then . else .skip = true end)
      elif (.prev | IN("-k", "-c")) then (if $m[$a] != null then .out += [$m[$a]] else error("unmapped upstream credential \($a) after \(.prev)") end)
      elif (.prev | IN("--srv-key", "--srv-cert")) then (if $m["srv:" + $a] != null then .out += [$m["srv:" + $a]] else error("unmapped upstream credential \($a) after \(.prev)") end)
      else .out += [$a] end | .prev = $a) | .out + [$o[] | select(.value != "-") | if .value == "+" then .flag else .flag, .value end]' <<< "$3"
}

# tf_deal <i> <N>: deals TLSfuzzer test entries to shard i of N (tlsfuzzer.sh i/N; 1/1 is the whole list).
# stdin, one entry per line: "<reason>\t<rest>", where <reason> is the entry's NOT APPLICABLE or LAB GAP reason from
# tlsfuzzer-applicability.tsv, or - when the entry runs; <rest> is passed through untouched.
# stdout: "<placement>\t<seq>\t<rest>\t<reason>" for every entry this shard owns:
#   not-applicable  (seq -): published by every shard; the plan is the same everywhere, and it never counts as run;
#   lab-gap         required coverage the lab cannot supply: it takes a sequence number like a runnable entry, so it
#                   is dealt to exactly ONE shard and makes only that shard red, not every shard;
#   run             a runnable entry dealt here.
# Required entries (lab gaps and runnable ones) share one sequence; entry k goes to shard ((k - 1) mod N) + 1.
tf_deal() {
  local i=$1 n=$2 seq=0 line why rest place
  while IFS= read -r line; do
    why=${line%%$'\t'*}; rest=${line#*$'\t'}
    case $why in
      -) place=run ;;
      "LAB GAP:"*) place=lab-gap ;;
      *) printf 'not-applicable\t-\t%s\t%s\n' "$rest" "$why"; continue ;;
    esac
    seq=$((seq + 1))
    [ $(( (seq - 1) % n + 1 )) -eq "$i" ] || continue
    printf '%s\t%03d\t%s\t%s\n' "$place" "$seq" "$rest" "$why"
  done
}

# tf_probe_na <table> <profile> <script> <log>: the failed probes of one script's run, each judged against the table's
# per-probe NOT APPLICABLE rows (PM ruling, 1 Dec; the safeguard of the h2spec row). A `probe` row names the probe (its
# name as the script prints it, or a family of names with *), the refusal the subject must give it (the last line the
# script logs for that probe, verbatim, e.g. "AssertionError: Unexpected message from peer: Alert(fatal,
# handshake_failure)") and the reason. A failed probe is NOT APPLICABLE only when a row names it AND every run of it in
# the log ends with exactly that refusal; anything else (no row, another answer, a ServerHello, a timeout) stays a failure.
# The log is upstream's, read only. stdout, one line per entry of the script's own FAILED list (in order, repeats kept):
# "na\t<probe>\t<reason>" or "fail\t<probe>\t-"; then "na\t<header>\t<reason>" for each `check` row whose closing check
# ended with exactly its result line (see below).
tf_probe_na() {
  local table=$1 p=$2 name=$3 log=$4 probe rows pat refusal w why end
  # Plain bash 3.2 as well (macOS runners run these tests): no arrays, no mapfile, no bash patterns.
  rows=$(awk -F'\t' -v p="$p" -v s="$name" 'NF == 6 && $1 == "probe" && $2 == s && ($3 == "*" || $3 == p) { print $4 "\t" $5 "\t" $6 }' "$table")
  while IFS= read -r probe; do
    why=-; end=
    while IFS=$'\t' read -r pat refusal w; do
      [ -n "$pat" ] && tf_glob "$probe" "$pat" || continue
      [ -n "$end" ] || end=$(tf_probe_end "$log" "$probe")
      if [ -n "$end" ] && [ "$end" = "$refusal" ]; then why=$w; break; fi
    done <<< "$rows"
    if [ "$why" = - ]; then printf 'fail\t%s\t-\n' "$probe"; else printf 'na\t%s\t%s\n' "$probe" "$why"; fi
  done < <(awk '/^FAILED:$/ { f = 1; next } f && /^\t'\''.*'\''$/ { print substr($0, 3, length($0) - 3); next } { f = 0 }' "$log")
  # `check` rows (owner ruling, 2 Dec, C4): a closing check adds to FAIL but is no FAILED entry. It is NOT APPLICABLE
  # only when its header line is in the log exactly once and the line right after it is exactly the row's result.
  awk -F'\t' -v p="$p" -v s="$name" 'NF == 6 && $1 == "check" && $2 == s && ($3 == "*" || $3 == p) { print $4 "\t" $5 "\t" $6 }' "$table" \
    | while IFS=$'\t' read -r pat refusal w; do
        [ -n "$pat" ] || continue
        if TF_H="$pat" TF_R="$refusal" awk 'BEGIN { h = ENVIRON["TF_H"]; r = ENVIRON["TF_R"] }
          prev == h { n++; if ($0 == r) ok++ } { prev = $0 } END { exit !(n == 1 && ok == 1) }' "$log"; then
          printf 'na\t%s\t%s\n' "$pat" "$w"
        fi
      done
}

# tf_glob <name> <pattern>: whether <name> is <pattern>, where only * is a wildcard (any run of characters); every
# other character, ? [ \ included, is itself. Both reach awk through the environment.
tf_glob() {
  TF_S=$1 TF_P=$2 awk 'BEGIN { s = ENVIRON["TF_S"]; n = split(ENVIRON["TF_P"], a, "*")
    if (n <= 1) exit !(s == ENVIRON["TF_P"])
    if (index(s, a[1]) != 1) exit 1
    s = substr(s, length(a[1]) + 1)
    for (i = 2; i < n; i++) { k = index(s, a[i]); if (!k) exit 1; s = substr(s, k + length(a[i])) }
    exit !(length(s) >= length(a[n]) && substr(s, length(s) - length(a[n]) + 1) == a[n]) }'
}

# tf_probe_end <log> <probe>: the last line every run of <probe> logged (a run's block goes from its header, `<probe> ...`
# or, in the scripts that repeat probes, `"<probe>" repeat <n>...`, to the next empty line), or nothing when the probe
# never ran or its runs ended differently. The name reaches awk through the environment, never as awk text.
tf_probe_end() {
  TF_H="$2 ..." TF_R="\"$2\" repeat " awk 'BEGIN { h = ENVIRON["TF_H"]; r = ENVIRON["TF_R"] }
    $0 == h || (index($0, r) == 1 && substr($0, length(r) + 1) ~ /^[0-9]+\.\.\.$/) { b = 1; last = ""; next }
    b && $0 == "" { b = 0; e[last]++; next }
    b { last = $0 }
    END { if (b) e[last]++; k = 0; for (x in e) { k++; out = x } if (k == 1) print out }' "$1"
}

# tf_tally <log>: "passed failed skipped" from the script's own closing summary, or nothing (a broken or missing
# summary). PASS and XFAIL pass, FAIL and XPASS fail. The counts must add up: to TOTAL (or TOTAL less SKIP); in the
# scripts that run each probe <n> times (their runs logged `"<probe>" repeat <i>...`, e.g. test-tls13-serverhello-random.py,
# whose TOTAL counts probes while PASS and FAIL count runs) to the number of runs the log shows instead.
tf_tally() {
  awk -F': ' '/^".*" repeat [0-9]+\.\.\.$/ { runs++ }
    $1 ~ /^(TOTAL|SKIP|PASS|XFAIL|FAIL|XPASS)$/ && $2 ~ /^[0-9]+$/ { n[$1]++; v[$1] = $2 }
    END { for (k in n) if (n[k] != 1) exit 1
          if (!("TOTAL" in v) || !("SKIP" in v) || !("PASS" in v) || !("XFAIL" in v) || !("FAIL" in v) || !("XPASS" in v)) exit 1
          r = v["PASS"] + v["XFAIL"] + v["FAIL"] + v["XPASS"]; t = runs ? runs : v["TOTAL"]
          if (r != t && r + v["SKIP"] != t) exit 1
          print v["PASS"] + v["XFAIL"], v["FAIL"] + v["XPASS"], v["SKIP"] }' "$1" 2>/dev/null
}

# tf_checks_explained <log> <excused runs>: whether the script's closing checks (tlsfuzzer helpers.uniqueness_check,
# which also makes it exit 1) failed only because <excused runs> NOT APPLICABLE runs left no value. A failed run records
# none, so "Unexpected number of values in 'X'. Expected: E, got: G." with E - G = the excused runs is their echo;
# "Duplicated entries in 'X'." (a value repeated: the check's own finding) or any other shortfall is not.
tf_checks_explained() {
  awk -v x="$2" '/^Duplicated entries in / { bad = 1 }
    /^Unexpected number of values in / {
      if (match($0, /Expected: [0-9]+, got: [0-9]+\.$/)) { split(substr($0, RSTART), a, /[^0-9]+/); if (a[2] - a[3] != x) bad = 1 }
      else bad = 1 }
    END { exit bad }' "$1"
}
