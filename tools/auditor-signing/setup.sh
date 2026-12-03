#!/usr/bin/env bash
# Onboard a workspace on a minivault, bake the users and the account of manifest.json, and write
# the Agora configuration. Running it again resumes where it stopped. See README.md.
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)

usage() {
  cat <<'EOF'
Usage: tools/auditor-signing/setup.sh <workspace> [--minivault <name or URL>]

Sets the workspace up in one run. Without arguments, the values come from .minivault/.env at the
root of the checkout. When this file does not exist, the script writes it with the values of the run.

  <workspace>   Workspace to create, or to complete when it already exists.
                Default: MINIVAULT_WORKSPACE from .minivault/.env.
  --minivault   Name of the minivault, such as erc7730audit, or its base URL.
                Default: MINIVAULT_URL from .minivault/.env, else erc7730audit.

Exits with 1 after the login links when Agora is not configured. Run it again once the problem is fixed.

Environment:
  MINIVAULT_STATE_DIR   Directory of the runs, instead of .minivault at the root of the checkout.
EOF
}

die() {
  printf 'Error: %s\n' "$*" >&2
  exit 1
}
info() { printf '==> %s\n' "$*" >&2; }
warn() { printf 'Warning: %s\n' "$*" >&2; }

workspace=""
minivault=""
while [[ $# -gt 0 ]]; do
  case $1 in
    -h | --help)
      usage
      exit 0
      ;;
    --minivault)
      [[ $# -ge 2 ]] || die "--minivault needs a value"
      minivault=$2
      shift 2
      ;;
    -*) die "unknown option $1" ;;
    *)
      [[ -z $workspace ]] || die "give one workspace only"
      workspace=$1
      shift
      ;;
  esac
done

# The runs hold the salts and the keys, so only the owner can read them.
umask 077
runs="${MINIVAULT_STATE_DIR:-$(cd "$script_dir/../.." && pwd)/.minivault}"
mkdir -p "$runs"
config="$runs/.env"
if [[ -f $config ]]; then
  set -a
  # shellcheck source=/dev/null
  . "$config"
  set +a
fi
workspace=${workspace:-${MINIVAULT_WORKSPACE:-}}
minivault=${minivault:-${MINIVAULT_URL:-erc7730audit}}
[[ -n $workspace ]] || die "no workspace. Give it as the first argument."
[[ $workspace =~ ^[A-Za-z0-9_-]+$ ]] || die "a workspace name only has letters, digits, _ and -"

case $minivault in
  https://*) url=${minivault%/} ;;
  *) url="https://$minivault.minivault.ledger-stg.com" ;;
esac
host=${url#https://}

if [[ ! -f $config ]]; then
  cat >"$config" <<EOF
# Minivault and workspace of tools/auditor-signing/setup.sh when it runs without arguments. See its README.md.
MINIVAULT_URL=$url
MINIVAULT_WORKSPACE=$workspace
EOF
  info "Wrote the minivault and the workspace in $config"
fi

for tool in revault openssl jq xxd; do
  command -v "$tool" >/dev/null || die "$tool is missing. See Prerequisites in README.md."
done

# The rule of the account names the API user, so its name comes from the manifest.
api_user=$(jq -r '.workspace.users.api[0].name // empty' "$script_dir/manifest.json")
[[ -n $api_user ]] || die "manifest.json has no API user"

export REVAULT_API_URL="$url/api"
export DEVICE_API_URL="$url/device-api"
export REVAULT_DEBUG_AUTH_TOKEN="${REVAULT_DEBUG_AUTH_TOKEN:-debug-auth-token}"
export REVAULT_ROOT_AUTH_TOKEN="${REVAULT_ROOT_AUTH_TOKEN:-root-auth-token}"
export FORCE_COLOR=0

state="$runs/$host/$workspace"
mkdir -p "$state"

# Onboarding. The emulated devices derive from the salt. The bake cannot log in to a workspace
# whose salt is not in the directory of the workspace.
info "Looking for an onboarding of $workspace on $host"
onboarding=$(revault get onboardings |
  jq -c --arg ws "$workspace" '[.[] | select(.workspaceName == $ws)] | sort_by(.createdAt) | last // empty')

salt_file="$state/salt"
if [[ ! -s $salt_file ]]; then
  [[ -z $onboarding ]] ||
    die "$workspace already has an onboarding, and its salt is not in $salt_file. Write the salt there and run again."
  openssl rand -hex 16 >"$salt_file"
fi
salt=$(tr -d '[:space:]' <"$salt_file")

if [[ -z $onboarding ]]; then
  info "Creating the onboarding of $workspace"
  onboarding_id=$(revault create onboarding --workspace "$workspace" --mode STANDALONE | jq -r '.id // empty')
  [[ -n $onboarding_id ]] || die "the onboarding creation returned no ID"
  step=NEW
else
  onboarding_id=$(jq -r .id <<<"$onboarding")
  step=$(jq -r .step <<<"$onboarding")
fi
if [[ $step != COMPLETED ]]; then
  info "Running the onboarding $onboarding_id with the emulated devices"
  revault onboard --salt "$salt" "$onboarding_id"
fi

# The API user approves with a P-256 key that only this machine holds.
key="$state/agora-operator.pem"
if [[ ! -s $key ]]; then
  info "Generating the P-256 key of the $api_user API user"
  openssl ecparam -name prime256v1 -genkey -noout -out "$key" 2>/dev/null
fi
pub_key=$(openssl ec -in "$key" -pubout -outform DER 2>/dev/null | tail -c 65 | xxd -p -c 65 | tr a-f A-F)
[[ $pub_key =~ ^04[0-9A-F]{128}$ ]] || die "cannot read the public key of $key"

manifest="$state/manifest.json"
jq --arg name "$api_user" --arg pubKey "$pub_key" \
  '(.workspace.users.api[] | select(.name == $name)).pubKey = $pubKey' \
  "$script_dir/manifest.json" >"$manifest"
account_name=$(jq -r '.workspace.accounts[0].name' "$manifest")

# Agora configuration. write_env quotes the values so that a shell can source the file.
env_file="$state/agora.env"
env_value() {
  if [[ -f $env_file ]]; then
    sed -n "s/^$1=//p" "$env_file" | tail -n 1 | sed -E "s/^'(.*)'\$/\\1/; s/^\"(.*)\"\$/\\1/"
  fi
}
write_env() {
  cat >"$env_file" <<EOF
# Agora configuration for the $workspace workspace on $host, written by tools/auditor-signing/setup.sh
VAULT_GATEWAY='$url/api'
VAULT_WORKSPACE='$workspace'
VAULT_KEY_ID='$key_id'
VAULT_KEY_SECRET='$key_secret'
VAULT_ACCOUNT_ID='$account_id'
EOF
}
# The CLI prints the API credentials once, when it creates the API user. save_credentials writes the
# last credentials of the given logs to agora.env, so a bake that fails afterwards keeps them.
save_credentials() {
  local line
  line=$(cat "$@" 2>/dev/null | grep -oE 'apiKeyId=[^[:space:],]+, apiKeySecret=[^[:space:],]+' | tail -n 1 || true)
  [[ -n $line ]] || return 0
  key_id=${line#apiKeyId=}
  key_id=${key_id%%,*}
  key_secret=${line##*apiKeySecret=}
  account_id=placeholder
  write_env
}

# Bake. The logs keep the API credentials, and the terminal shows them masked.
log="$state/bake.log"
run_log="$state/bake-last.log"
# Credentials that a stopped bake printed, but that agora.env never got. When a signal stops a bake,
# the bake saves nothing, and bake-last.log is newer than agora.env.
if [[ ! -f $env_file ]]; then
  save_credentials "$log" "$run_log"
elif [[ $run_log -nt $env_file ]]; then
  save_credentials "$run_log"
fi
bake() {
  info "Baking $manifest"
  revault bake --salt "$salt" --workspace "$workspace" "$manifest" 2>&1 |
    tee "$run_log" | sed -E 's/(apiKeySecret=)[^[:space:],]+/\1***/' >&2
  local status=${PIPESTATUS[0]}
  {
    printf '### %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    cat "$run_log"
  } >>"$log"
  save_credentials "$run_log"
  return "$status"
}
if ! bake; then
  grep -q "being created by another pending request" "$run_log" || die "the bake failed, see $log"
  # Only ACTIVE users count as existing for the bake, so a creation request left pending by an
  # interrupted bake blocks the next one.
  warn "an earlier bake left a request pending. Rejecting the pending requests, then baking again."
  revault request rejectAll --workspace "$workspace" --salt "$salt"
  bake || die "the bake failed, see $log"
fi

key_id=$(env_value VAULT_KEY_ID)
key_secret=$(env_value VAULT_KEY_SECRET)
account_id=$(env_value VAULT_ACCOUNT_ID)

agora_issue=""
if [[ -z $key_id || -z $key_secret ]]; then
  agora_issue="No credentials for $api_user, because the API user existed before this run. Write them in $env_file, as README.md explains."
elif [[ -z $account_id || $account_id == placeholder ]]; then
  account_id=placeholder
  if command -v agora >/dev/null; then
    info "Looking up the ID of the $account_name account with Agora"
    # Agora needs a VAULT_ACCOUNT_ID, but it does not read it to list the accounts.
    found=$(VAULT_GATEWAY="$url/api" VAULT_WORKSPACE="$workspace" VAULT_KEY_ID="$key_id" \
      VAULT_KEY_SECRET="$key_secret" VAULT_ACCOUNT_ID=placeholder agora accounts |
      jq -r --arg name "$account_name" '[.[] | select(.name == $name)][0].id // empty') || true
    if [[ -n $found ]]; then
      account_id=$found
    else
      agora_issue="Agora did not find the $account_name account, so VAULT_ACCOUNT_ID stays a placeholder."
    fi
  else
    agora_issue="The agora binary is not in PATH, so VAULT_ACCOUNT_ID stays a placeholder. See Prerequisites in README.md."
  fi
  write_env
fi

cat <<EOF

Workspace $workspace is ready on $url

Web UI, software devices. Each link gives the salt:
  admin, device 4:     $url/switch-device?index=4&salt=$salt
  operator, device 10: $url/switch-device?index=10&salt=$salt
  operator, device 11: $url/switch-device?index=11&salt=$salt

EOF
if [[ -n $agora_issue ]]; then
  printf 'Salt, key, manifest, Agora configuration and bake log: %s\n\n' "$state"
  die "Agora is not configured. $agora_issue Run the script again once the problem is fixed."
fi

cat <<EOF
Agora commands. The binary does not read agora.env, so each subshell loads it:
  (set -a && . $env_file && agora request --field note="test" --field digest=0x\$(openssl rand -hex 32))
  (set -a && . $env_file && agora get --id <REQUEST_ID>)
Then approve the request in the web UI as device 10, then as device 11. Vault signs after both.

Salt, key, manifest, Agora configuration and bake log: $state
EOF
