#!/usr/bin/env bash
# Turns on Onesa Identity's confirmation emails (account deletion) on the VM.
# Run it in a terminal, as root, with a terminal attached:
#   ssh -t ubuntu@onesa-portfolio-worker 'sudo bash /var/lib/onesa/identity-mail-setup.sh'
# It asks for a Resend API key without showing it. Create one first in Resend:
# API Keys -> Create API key, name "Onesa Identity", permission "Sending
# access", domain mail.onesa.eu. Run it again to replace the key; run it with
# "off" to turn mail off again.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run with sudo." >&2; exit 1; }
DIR=/etc/onesa/identity
KEY=$DIR/resend-api.key
C3=$DIR/account-mail.compose.yaml
ENVF=$DIR/production.env
C1=/opt/onesa/identity/releases/1739640a158a1f45b11cd8c3bf4770d85613c7f8/compose.oracle.yaml
C2=$DIR/account-authenticator.compose.yaml
LOCK=/var/lib/onesa/portfolio-deploy.lock
FROM=${IDENTITY_MAIL_FROM:-Onesa <account@mail.onesa.eu>}
compose() { docker compose -p onesa-identity-production --env-file "$ENVF" -f "$C1" -f "$C2" "$@"; }
healthy() {
  for _ in $(seq 1 40); do
    [ "$(docker inspect -f '{{.State.Health.Status}}' onesa-identity-production-identity-1 2>/dev/null)" = healthy ] && return 0
    sleep 3
  done
  return 1
}
exec 9>"$LOCK"; flock 9

if [ "${1:-}" = off ]; then
  rm -f "$C3"
  compose up -d identity && healthy && echo "Mail is off; Identity is healthy." || { echo "Identity isn't healthy; check: docker logs onesa-identity-production-identity-1" >&2; exit 1; }
  exit 0
fi

docker exec onesa-identity-production-identity-1 test -f /app/src/mail.js || {
  echo "The running Identity release can't send mail yet. Deploy the release with mail support first." >&2; exit 1; }
read -rsp "Paste the Resend API key for Onesa Identity (it won't show): " value; echo
[[ $value =~ ^re_[A-Za-z0-9_]{8,200}$ ]] || { echo "That doesn't look like a Resend API key (re_...). Nothing changed." >&2; exit 1; }
BACKUP=$(mktemp -d /root/identity-mail-setup-XXXX)
[ -f "$KEY" ] && cp -a "$KEY" "$BACKUP/"
[ -f "$C3" ] && cp -a "$C3" "$BACKUP/"
umask 077
printf '%s\n' "$value" > "$KEY.new"; unset value
chown --reference="$DIR/account-authenticator.key" "$KEY.new"; chmod 400 "$KEY.new"; mv -f "$KEY.new" "$KEY"
cat > "$C3.new" <<YAML
# Onesa Identity confirmation emails (scripts/identity-mail-setup.sh).
services:
  identity:
    environment:
      IDENTITY_MAIL_PROVIDER: resend
      IDENTITY_MAIL_FROM: "$FROM"
      IDENTITY_MAIL_REPLY_TO: info@onesa.eu
      RESEND_API_KEY_FILE: /run/secrets/resend_api_key
    secrets:
      - resend_api_key
secrets:
  resend_api_key:
    file: $KEY
YAML
chmod 644 "$C3.new"; mv -f "$C3.new" "$C3"

if compose -f "$C3" up -d identity && healthy && \
   docker exec onesa-identity-production-identity-1 printenv IDENTITY_MAIL_PROVIDER | grep -qx resend; then
  echo "Mail is on: Identity sends deletion confirmations from $FROM."
  echo "Previous key and settings (if any) are in $BACKUP."
else
  echo "Identity didn't start with mail on. Putting the previous settings back." >&2
  rm -f "$C3" "$KEY"
  [ -f "$BACKUP/$(basename "$KEY")" ] && cp -a "$BACKUP/$(basename "$KEY")" "$KEY"
  [ -f "$BACKUP/$(basename "$C3")" ] && cp -a "$BACKUP/$(basename "$C3")" "$C3"
  if [ -f "$C3" ]; then compose -f "$C3" up -d identity; else compose up -d identity; fi
  healthy && echo "Identity is healthy again." >&2
  docker logs --tail 20 onesa-identity-production-identity-1 2>&1 | grep -v -i -E 're_[A-Za-z0-9_]{8,}' >&2 || true
  exit 1
fi
