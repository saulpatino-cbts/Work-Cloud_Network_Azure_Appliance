#!/usr/bin/env bash
# Offline cases for scripts/ci/check_release_drained.sh (CORE #341 release
# boundary). `az` and `sleep` are mocks; no Azure call is made.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
GATE="$ROOT/scripts/ci/check_release_drained.sh"
TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
export MOCK_DIR="$TMP" PATH="$TMP:$PATH" MIGRATION_DRAIN_TIMEOUT_SECONDS=0 MIGRATION_DRAIN_POLL_SECONDS=0
cat > "$TMP/az" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "$MOCK_DIR/calls"
key=""
case "$*" in
  "containerapp list "*) key=apps ;;
  "containerapp show --name "*) key="show-$4" ;;
  "containerapp revision list --name "*) key="revisions-$5" ;;
  "containerapp job list "*) key=jobs ;;
  "containerapp job execution list --name "*) key="executions-$6" ;;
  *) echo "Unexpected mocked command: $*" >&2; exit 99 ;;
esac
[[ -f "$MOCK_DIR/fail-$key" ]] && exit 1
[[ -f "$MOCK_DIR/slow-$key" ]] && /bin/sleep "$(cat "$MOCK_DIR/slow-$key")"
cat "$MOCK_DIR/$key"
MOCK
printf '#!/usr/bin/env bash\nexit 0\n' > "$TMP/sleep"
chmod +x "$TMP/az" "$TMP/sleep"

RG=rg-cna-dev-eus2
WEB=cna-dev-eus2-ca-web
NEW=docker.io/ns/cna:web-sha-bbbbbbb
OLD=docker.io/ns/cna:web-sha-aaaaaaa

revision() { # name active traffic replicas image [provisioning-state]
  printf '{"name":"%s","properties":{"active":%s,"trafficWeight":%s,"replicas":%s,"provisioningState":"%s","template":{"containers":[{"name":"cna-web","image":"%s"}]}}}' "$1" "$2" "$3" "$4" "${6-Provisioned}" "$5"
}
show() { # latest-ready-revision template-image
  printf '{"name":"%s","properties":{"latestReadyRevisionName":"%s","template":{"containers":[{"name":"cna-web","image":"%s"}]}}}' "$WEB" "$@" > "$TMP/show-$WEB"
}
execution() { printf '{"name":"%s","properties":{"status":"%s"}}' "$@"; }

reset() {
  rm -f "$TMP"/*.json "$TMP"/fail-* "$TMP"/slow-* "$TMP"/apps "$TMP"/show-* "$TMP"/revisions-* "$TMP"/jobs "$TMP"/executions-*
  printf '[{"name":"%s"},{"name":"cna-dev-eus2-ca-api"}]' "$WEB" > "$TMP/apps"
  show "$WEB--new" "$NEW"
  printf '[%s,%s]' "$(revision "$WEB--new" true 100 1 "$NEW")" "$(revision "$WEB--old" false 0 0 "$OLD")" > "$TMP/revisions-$WEB"
  printf '[{"name":"job-migrate-100"},{"name":"job-aiprobe-100"}]' > "$TMP/jobs"
  printf '[%s]' "$(execution job-migrate-100-x Succeeded)" > "$TMP/executions-job-migrate-100"
  : > "$TMP/calls"
}
pass() {
  if ! bash "$GATE" "$@" > "$TMP/output" 2>&1; then
    cat "$TMP/output" >&2; echo "Expected the gate to pass: $CASE" >&2; exit 1
  fi
}
fail() { # expected-error-substring args...
  local want="$1"; shift
  if bash "$GATE" "$@" > "$TMP/output" 2>&1; then
    cat "$TMP/output" >&2; echo "Expected the gate to fail: $CASE" >&2; exit 1
  fi
  if ! grep -q '::error::' "$TMP/output" || ! grep -qF -- "$want" "$TMP/output"; then
    cat "$TMP/output" >&2; echo "Missing ::error:: '$want': $CASE" >&2; exit 1
  fi
}

CASE="drained environment"; reset; pass "$RG" "$WEB"
grep -q "containerapp revision list --name $WEB --resource-group $RG --all" "$TMP/calls"
grep -q "containerapp job execution list --name job-migrate-100" "$TMP/calls"
if grep -q "job-aiprobe-100" <(grep 'execution list' "$TMP/calls"); then
  echo "Only job-migrate-* executions are the migrator's: $CASE" >&2; exit 1
fi

CASE="greenfield: no web app, no jobs"; reset; printf '[]' > "$TMP/apps"; printf '[]' > "$TMP/jobs"; pass "$RG" "$WEB"

CASE="prior migrators are checked before the web app"; reset; pass "$RG" "$WEB"
[[ "$(head -n 1 "$TMP/calls")" == "containerapp job list --resource-group $RG --output json" ]]

CASE="web app discovered by suffix without a name"; reset
printf '[%s,%s]' "$(revision "$WEB--new" true 100 1 "$NEW")" "$(revision "$WEB--old" true 0 1 "$OLD")" > "$TMP/revisions-$WEB"
fail "$WEB--old" "$RG"

CASE="older revision still has replicas"; reset
printf '[%s,%s]' "$(revision "$WEB--new" true 100 1 "$NEW")" "$(revision "$WEB--old" false 0 2 "$OLD")" > "$TMP/revisions-$WEB"
fail "$WEB--old" "$RG" "$WEB"
[[ "$(grep -c 'revision list' "$TMP/calls")" == 1 ]] # a timeout of 0 probes exactly once

CASE="older revision still has traffic"; reset
printf '[%s,%s]' "$(revision "$WEB--new" true 50 1 "$NEW")" "$(revision "$WEB--old" true 50 0 "$OLD")" > "$TMP/revisions-$WEB"
fail "$WEB--old" "$RG" "$WEB"
grep -qF "no single live cna-web image" "$TMP/output"
grep -qF "Do not deactivate these" "$TMP/output"

CASE="inactive revision of the live image still has replicas"; reset
printf '[%s,%s]' "$(revision "$WEB--new" true 100 1 "$NEW")" "$(revision "$WEB--prev" false 0 1 "$NEW")" > "$TMP/revisions-$WEB"
fail "$WEB--prev" "$RG" "$WEB"

CASE="unreported traffic weight blocks"; reset
printf '[%s,%s]' "$(revision "$WEB--new" true 100 1 "$NEW")" "$(revision "$WEB--old" false null 0 "$OLD")" > "$TMP/revisions-$WEB"
fail "$WEB--old" "$RG" "$WEB"

CASE="unknown traffic elsewhere voids the latest-ready fallback"; reset
printf '[%s,%s]' "$(revision "$WEB--new" true 0 0 "$NEW")" "$(revision "$WEB--old" true null 1 "$OLD")" > "$TMP/revisions-$WEB"
fail "no single live cna-web image" "$RG" "$WEB"
grep -qF "revisions with traffic: $WEB--old" "$TMP/output"

CASE="serving revision with an unreported replica count"; reset
printf '[%s]' "$(revision "$WEB--new" true 100 null "$NEW")" > "$TMP/revisions-$WEB"
fail "revision $WEB--new (active=true, traffic=100, replicas=null" "$RG" "$WEB"
grep -qF "unknown or malformed state" "$TMP/output"
if grep -qF "image=$NEW) is superseded" "$TMP/output"; then echo "FAIL: $CASE: serving revision called superseded"; exit 1; fi

CASE="inactive drained revision without a cna-web container"; reset
printf '[%s,{"name":"%s","properties":{"active":false,"trafficWeight":0,"replicas":0,"template":{"containers":[]}}}]' "$(revision "$WEB--new" true 100 1 "$NEW")" "$WEB--old" > "$TMP/revisions-$WEB"
fail "$WEB--old" "$RG" "$WEB"

CASE="inactive drained revision with an empty or duplicated cna-web image"; reset
printf '[%s,%s]' "$(revision "$WEB--new" true 100 1 "$NEW")" "$(revision "$WEB--old" false 0 0 "")" > "$TMP/revisions-$WEB"
fail "$WEB--old" "$RG" "$WEB"
printf '[%s,{"name":"%s","properties":{"active":false,"trafficWeight":0,"replicas":0,"template":{"containers":[{"name":"cna-web","image":"%s"},{"name":"cna-web","image":"%s"}]}}}]' "$(revision "$WEB--new" true 100 1 "$NEW")" "$WEB--old" "$OLD" "$OLD" > "$TMP/revisions-$WEB"
fail "$WEB--old" "$RG" "$WEB"

CASE="explicit web app name without the -ca-web suffix"; reset
printf '[{"name":"custom-web"}]' > "$TMP/apps"
show "$WEB--new" "$NEW"; mv "$TMP/show-$WEB" "$TMP/show-custom-web"
printf '[%s,%s]' "$(revision "$WEB--new" true 100 1 "$NEW")" "$(revision "$WEB--old" true 0 0 "$OLD")" > "$TMP/revisions-custom-web"
fail "web custom-web: revision $WEB--old" "$RG" custom-web

CASE="serving revision without a cna-web container"; reset
printf '[{"name":"%s","properties":{"active":true,"trafficWeight":100,"replicas":1,"template":{"containers":[{"name":"other","image":"%s"}]}}}]' "$WEB--new" "$NEW" > "$TMP/revisions-$WEB"
fail "no single live cna-web image" "$RG" "$WEB"

CASE="serving revision with an empty cna-web image"; reset
printf '[%s]' "$(revision "$WEB--new" true 100 1 "")" > "$TMP/revisions-$WEB"
fail "no single live cna-web image" "$RG" "$WEB"

CASE="unreported replica count blocks"; reset
printf '[%s,%s]' "$(revision "$WEB--new" true 100 1 "$NEW")" "$(revision "$WEB--old" false 0 null "$OLD")" > "$TMP/revisions-$WEB"
fail "$WEB--old" "$RG" "$WEB"

CASE="older revision drains while waiting"; reset
export MIGRATION_DRAIN_TIMEOUT_SECONDS=30
printf '[%s,%s]' "$(revision "$WEB--new" true 100 1 "$NEW")" "$(revision "$WEB--old" false 0 1 "$OLD")" > "$TMP/revisions-$WEB"
cat > "$TMP/sleep" <<SLEEP
#!/usr/bin/env bash
printf '[%s,%s]' '$(revision "$WEB--new" true 100 1 "$NEW")' '$(revision "$WEB--old" false 0 0 "$OLD")' > "$TMP/revisions-$WEB"
SLEEP
pass "$RG" "$WEB"
[[ "$(grep -c 'revision list' "$TMP/calls")" == 2 ]]
export MIGRATION_DRAIN_TIMEOUT_SECONDS=0
printf '#!/usr/bin/env bash\nexit 0\n' > "$TMP/sleep"

CASE="drain gate gives up at the deadline"
reset
export MIGRATION_DRAIN_TIMEOUT_SECONDS=1
printf '[%s,%s]' "$(revision "$WEB--new" true 100 1 "$NEW")" "$(revision "$WEB--old" false 0 1 "$OLD")" > "$TMP/revisions-$WEB"
printf '#!/usr/bin/env bash\nexec /bin/sleep "$@"\n' > "$TMP/sleep"
export MIGRATION_DRAIN_POLL_SECONDS=5
fail "after 1s" "$RG" "$WEB"
[[ "$(grep -c 'revision list' "$TMP/calls")" == 2 ]]
export MIGRATION_DRAIN_TIMEOUT_SECONDS=0 MIGRATION_DRAIN_POLL_SECONDS=0
printf '#!/usr/bin/env bash\nexit 0\n' > "$TMP/sleep"

CASE="a clean probe after the deadline does not count"
reset
export MIGRATION_DRAIN_TIMEOUT_SECONDS=1
printf '[%s,%s]' "$(revision "$WEB--new" true 100 1 "$NEW")" "$(revision "$WEB--old" false 0 1 "$OLD")" > "$TMP/revisions-$WEB"
cat > "$TMP/sleep" <<SLEEP
#!/usr/bin/env bash
printf '[%s,%s]' '$(revision "$WEB--new" true 100 1 "$NEW")' '$(revision "$WEB--old" false 0 0 "$OLD")' > "$TMP/revisions-$WEB"
/bin/sleep 1.2
SLEEP
fail "after 1s" "$RG" "$WEB"
grep -qF "confirmed drained only after the 1s deadline" "$TMP/output"
export MIGRATION_DRAIN_TIMEOUT_SECONDS=0
printf '#!/usr/bin/env bash\nexit 0\n' > "$TMP/sleep"

CASE="a slow first probe does not pass a positive timeout"; reset
export MIGRATION_DRAIN_TIMEOUT_SECONDS=1
printf '1.3' > "$TMP/slow-revisions-$WEB"
fail "after 1s" "$RG" "$WEB"
grep -qF "confirmed drained only after the 1s deadline" "$TMP/output"
[[ "$(grep -c 'revision list' "$TMP/calls")" == 1 ]]
export MIGRATION_DRAIN_TIMEOUT_SECONDS=0

CASE="a zero timeout is one probe that counts however slow"; reset
printf '0.3' > "$TMP/slow-revisions-$WEB"
pass "$RG" "$WEB"
[[ "$(grep -c 'revision list' "$TMP/calls")" == 1 ]]

for bad in 1801 abc -1 "1.5" " " 18446744073709551616 18446744073709551621; do
  CASE="drain timeout '${bad}' is rejected"; reset
  MIGRATION_DRAIN_TIMEOUT_SECONDS="$bad" fail "from 0 to 1800" "$RG" "$WEB"
  [[ ! -s "$TMP/calls" ]]
done
CASE="drain poll 'x' is rejected"; reset
MIGRATION_DRAIN_POLL_SECONDS=x fail "from 0 to 1800" "$RG" "$WEB"
CASE="drain poll that would overflow is rejected"; reset
MIGRATION_DRAIN_POLL_SECONDS=18446744073709551616 fail "from 0 to 9999" "$RG" "$WEB"
[[ ! -s "$TMP/calls" ]]
CASE="unset drain timeout defaults to 600 and passes a drained environment"; reset
env -u MIGRATION_DRAIN_TIMEOUT_SECONDS bash "$GATE" "$RG" "$WEB" > "$TMP/output" 2>&1
CASE="maximum drain timeout 1800 is accepted"; reset
MIGRATION_DRAIN_TIMEOUT_SECONDS=1800 pass "$RG" "$WEB"

CASE="two active revisions of the live image: not a single completed revision"; reset
printf '[%s,%s]' "$(revision "$WEB--new" true 100 1 "$NEW")" "$(revision "$WEB--new2" true 0 0 "$NEW")" > "$TMP/revisions-$WEB"
fail "not on a single completed revision" "$RG" "$WEB"
grep -qF "2 active revision(s)" "$TMP/output"

for state in Provisioning Failed ""; do
  CASE="active revision in provisioningState '${state}'"; reset
  printf '[%s,%s]' "$(revision "$WEB--new" true 100 1 "$NEW" "$state")" "$(revision "$WEB--old" false 0 0 "$OLD")" > "$TMP/revisions-$WEB"
  fail "not on a single completed revision" "$RG" "$WEB"
done

CASE="extra active Failed revision with no traffic or replicas is named as safe to deactivate"; reset
printf '[%s,%s]' "$(revision "$WEB--new" true 100 1 "$NEW")" "$(revision "$WEB--cfg" true 0 0 "$NEW" Failed)" > "$TMP/revisions-$WEB"
fail "Confirmed non-serving failed revision(s) $WEB--cfg" "$RG" "$WEB"
grep -qF "or as confirmed non-serving failed (active, Failed" "$TMP/output"

CASE="a lone active Failed revision is not named as safe to deactivate"; reset
printf '[%s,%s]' "$(revision "$WEB--new" true 0 0 "$NEW" Failed)" "$(revision "$WEB--old" false 0 0 "$OLD")" > "$TMP/revisions-$WEB"
fail "not on a single completed revision" "$RG" "$WEB"
if grep -qF "Confirmed non-serving failed revision(s)" "$TMP/output"; then echo "FAIL: $CASE" >&2; exit 1; fi

for list in jobs apps; do
  CASE="an unnamed entry in the ${list} list fails closed"; reset
  if [[ "$list" == jobs ]]; then
    printf '[{"name":"job-migrate-100"},{"name":""}]' > "$TMP/jobs"; want="named jobs"
  else
    printf '[{"name":"%s"},{"id":"x"}]' "$WEB" > "$TMP/apps"; want="named apps"
  fi
  fail "$want" "$RG" "$WEB"
done

CASE="fully drained web app (no active revision) passes"; reset
printf '[%s,%s]' "$(revision "$WEB--live" false 0 0 "$NEW" Deprovisioned)" "$(revision "$WEB--old" false 0 0 "$OLD")" > "$TMP/revisions-$WEB"
pass "$RG" "$WEB"
grep -qF "fully drained" "$TMP/output"

CASE="all-inactive revisions with a missing, empty or duplicated cna-web image do not pass"; reset
printf '[{"name":"%s","properties":{"active":false,"trafficWeight":0,"replicas":0,"template":{"containers":[]}}}]' "$WEB--live" > "$TMP/revisions-$WEB"
fail "Older releases are not drained" "$RG" "$WEB"
printf '[%s]' "$(revision "$WEB--live" false 0 0 "")" > "$TMP/revisions-$WEB"
fail "Older releases are not drained" "$RG" "$WEB"
printf '[{"name":"%s","properties":{"active":false,"trafficWeight":0,"replicas":0,"template":{"containers":[{"name":"cna-web","image":"%s"},{"name":"cna-web","image":"%s"}]}}}]' "$WEB--live" "$NEW" "$NEW" > "$TMP/revisions-$WEB"
fail "Older releases are not drained" "$RG" "$WEB"

CASE="an empty revision list for an existing app is not fully drained"; reset
printf '[]' > "$TMP/revisions-$WEB"
fail "Older releases are not drained" "$RG" "$WEB"
if grep -qF "fully drained" "$TMP/output"; then echo "FAIL: $CASE" >&2; exit 1; fi

CASE="no active revision but replicas or unknown counts remain"; reset
printf '[%s,%s]' "$(revision "$WEB--live" false 0 1 "$NEW")" "$(revision "$WEB--old" false 0 0 "$OLD")" > "$TMP/revisions-$WEB"
fail "Older releases are not drained" "$RG" "$WEB"
printf '[%s]' "$(revision "$WEB--live" false 0 null "$NEW")" > "$TMP/revisions-$WEB"
fail "Older releases are not drained" "$RG" "$WEB"

CASE="an inactive revision need not be Provisioned"; reset
printf '[%s,%s]' "$(revision "$WEB--new" true 100 1 "$NEW")" "$(revision "$WEB--old" false 0 0 "$OLD" Deprovisioned)" > "$TMP/revisions-$WEB"
pass "$RG" "$WEB"

for status in Succeeded Failed Stopped; do
  CASE="migrator execution in terminal status '${status}'"; reset
  printf '[%s]' "$(execution job-migrate-90-a "$status")" > "$TMP/executions-job-migrate-100"
  pass "$RG" "$WEB"
done

for status in Running Processing Unknown ""; do
  CASE="migrator execution in status '${status}'"; reset
  printf '[%s,%s]' "$(execution job-migrate-90-a Succeeded)" "$(execution job-migrate-90-b "$status")" > "$TMP/executions-job-migrate-100"
  fail "job-migrate-90-b" "$RG" "$WEB"
done

CASE="older revision is active with no traffic and no replicas (a label could reach it)"; reset
printf '[%s,%s]' "$(revision "$WEB--new" true 100 1 "$NEW")" "$(revision "$WEB--old" true 0 0 "$OLD")" > "$TMP/revisions-$WEB"
fail "$WEB--old" "$RG" "$WEB"

CASE="failed rollout: live image is the serving one, not the template's"; reset
show "$WEB--old" "$NEW"
printf '[%s,%s]' "$(revision "$WEB--old" true 100 1 "$OLD")" "$(revision "$WEB--new" true 0 0 "$NEW")" > "$TMP/revisions-$WEB"
fail "$WEB--new" "$RG" "$WEB"
grep -qF "live (serving) image $OLD" "$TMP/output"
if grep -q "revision $WEB--old " "$TMP/output"; then
  echo "The serving revision must never be named for deactivation: $CASE" >&2; exit 1
fi

CASE="failed rollout with the failed revision deactivated"; reset
show "$WEB--old" "$NEW"
printf '[%s,%s]' "$(revision "$WEB--old" true 100 1 "$OLD")" "$(revision "$WEB--new" false 0 0 "$NEW")" > "$TMP/revisions-$WEB"
pass "$RG" "$WEB"

CASE="no traffic anywhere: live image is the latest ready revision's"; reset
printf '[%s,%s]' "$(revision "$WEB--new" true 0 0 "$NEW")" "$(revision "$WEB--old" false 0 0 "$OLD")" > "$TMP/revisions-$WEB"
pass "$RG" "$WEB"
show "" "$NEW"
fail "no single live cna-web image" "$RG" "$WEB"

CASE="serving revision with two cna-web containers"; reset
printf '[{"name":"%s","properties":{"active":true,"trafficWeight":100,"replicas":1,"template":{"containers":[{"name":"cna-web","image":"%s"},{"name":"cna-web","image":"%s"}]}}}]' "$WEB--new" "$NEW" "$OLD" > "$TMP/revisions-$WEB"
fail "no single live cna-web image" "$RG" "$WEB"

calls=1
for key in jobs executions-job-migrate-100 apps "show-$WEB" "revisions-$WEB"; do
  CASE="az read failure: $key"; reset; : > "$TMP/fail-$key"
  fail "failed" "$RG" "$WEB"
  if [[ "$(grep -c "" "$TMP/calls")" != "$calls" ]]; then
    echo "A read failure must stop the gate at once, after exactly $calls az call(s): $CASE" >&2; exit 1
  fi
  calls=$((calls + 1))
done

for key in apps "revisions-$WEB" jobs executions-job-migrate-100; do
  CASE="non-array answer: $key"; reset; printf '{"error":"x"}' > "$TMP/$key"
  fail "not the JSON array" "$RG" "$WEB"
done
CASE="non-object answer: show-$WEB"; reset; printf '[]' > "$TMP/show-$WEB"
fail "not the JSON object" "$RG" "$WEB"

for key in apps "show-$WEB" "revisions-$WEB" jobs executions-job-migrate-100; do
  for answer in "" "   " "[] []"; do
    CASE="blank or multi-document answer '$answer': $key"; reset; printf '%s\n' "$answer" > "$TMP/$key"
    fail "not the JSON" "$RG" "$WEB"
  done
done

CASE="no resource group"; reset; fail "no resource group" ""

echo "check_release_drained.sh: all cases passed."
