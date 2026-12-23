#!/usr/bin/env bash
set -euo pipefail
ROOT="${IP_SSL_ENTRY_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
TEMP=$(mktemp -d)
trap 'rm -rf "$TEMP"' EXIT
export red='' green='' yellow='' blue='' plain='' release=ubuntu
source "$ROOT/scripts/lib/ip-ssl.sh"
rc-service() {
    case "$*" in
        'x-ui stop') : ;;
        'crond status') [[ "${CROND_RUNNING:-0}" == 1 ]] ;;
        'dcron start') printf 'rc-service %s\n' "$*" >> "$TEMP/cron" ;;
        *) return 1 ;;
    esac
}
rc-update() { printf 'rc-update %s\n' "$*" >> "$TEMP/cron"; }
ip_ssl_enable_openrc_cron ubuntu
CROND_RUNNING=1 ip_ssl_enable_openrc_cron alpine
[[ ! -e "$TEMP/cron" ]] || fail 'an existing cron service was disturbed'
ip_ssl_enable_openrc_cron alpine
[[ "$(cat "$TEMP/cron")" == $'rc-update add dcron default\nrc-service dcron start' ]] || fail 'Alpine cron was not enabled and started'
printf 'PASS: IP setup keeps an existing daemon and enables Alpine cron when needed\n'
