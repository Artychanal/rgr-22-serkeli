#!/bin/sh
set -eu

base=http://127.0.0.1:8080/WebGoat
workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT

if [ -n "$(awk '$2 == "00000000" {print $1}' /proc/net/route)" ]; then
    echo 'Unexpected default network route' >&2
    exit 1
fi

curl --fail --silent --show-error --output /dev/null "$base/actuator/health"
printf 'Health endpoint reachable, no default IPv4 route\n'

request_status() {
    curl --silent --show-error --output "$workdir/response" --write-out '%{http_code}' "$@"
}

expect_status() {
    expected=$1
    shift
    actual=$(request_status "$@")
    if [ "$actual" != "$expected" ]; then
        printf 'Expected HTTP %s, got %s\n' "$expected" "$actual" >&2
        exit 1
    fi
}

expect_status 302 "$base/mail/count"
suffix="$(date +%s)-$$"
for label in a b; do
    username="rgr22-$label-$suffix"
    cookies="$workdir/$label.cookies"
    expect_status 302 \
        --data "username=$username&password=Lab22demo&matchingPassword=Lab22demo&agree=agree" \
        "$base/register.mvc"
    expect_status 302 --cookie-jar "$cookies" \
        --data "username=$username&password=Lab22demo" "$base/login"
    expect_status 200 --cookie "$cookies" "$base/mail/count"
    expect_status 403 --cookie "$cookies" "$base/service/admin/users"
    printf '%s: registration 302, login 302, authenticated mailbox count 200, platform admin denied 403\n' "$username"
done
exit 0
