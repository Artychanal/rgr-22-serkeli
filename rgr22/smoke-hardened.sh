#!/bin/sh
set -eu
base=http://127.0.0.1:8080/WebGoat
task_dir=$(mktemp -d)
trap 'rm -f "$task_dir/cookies" "$task_dir/body"; rmdir "$task_dir"' EXIT
cookies="$task_dir/cookies"
check() {
    expected=$1
    label=$2
    shift 2
    actual=$(curl --silent --show-error --output "$task_dir/body" --write-out '%{http_code}' --cookie "$cookies" --cookie-jar "$cookies" "$@")
    printf '%s: expected=%s actual=%s\n' "$label" "$expected" "$actual"
    test "$expected" = "$actual"
}
username="rgr22-fixed-$(date +%s)-$$"
check 302 registration --data "username=$username&password=Training22&matchingPassword=Training22&agree=agree" "$base/register.mvc"
check 302 login --data "username=$username&password=Training22" "$base/login"
check 200 lesson-login --data 'username=tom&password=cat' "$base/IDOR/login"
check 200 own-profile "$base/IDOR/profile/2342384"
check 403 V-01 "$base/IDOR/profile/2342388"
check 403 V-02 -X PUT -H 'Content-Type: application/json' --data '{"userId":"2342388","color":"red","role":1}' "$base/IDOR/profile/2342388"
check 200 own-color-update -X PUT -H 'Content-Type: application/json' --data '{"userId":"2342384","color":"green","role":3}' "$base/IDOR/profile/2342384"
check 200 own-profile-after-update "$base/IDOR/profile/2342384"
grep -q 'color=green' "$task_dir/body"
check 403 V-03 -H 'Content-Type: application/json' "$base/access-control/users"
check 403 V-04 -X POST -H 'Content-Type: application/json' --data '{"username":"rgr22-denied","password":"synthetic","admin":false}' "$base/access-control/users"
check 400 V-05 "$base/PathTraversal/random-picture?id=%2E%2E%2F%2E%2E%2Fpath-traversal-secret"
check 200 allowed-image "$base/PathTraversal/random-picture?id=1"
printf 'All hardened HTTP checks passed\n'
