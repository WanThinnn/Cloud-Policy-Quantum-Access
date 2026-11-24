#!/usr/bin/env bash
# System-wide action only. Run setup.sh separately as the browser's normal user.
set -euo pipefail
if [[ $(uname -s) != Linux || $EUID -ne 0 ]]; then
    printf '%s\n' 'Run sudo bash ./install-linux-policy.sh on Linux.' >&2
    exit 1
fi
package=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source_policy="$package/com.cpqa.crypto-agent.policy"
target=/usr/share/polkit-1/actions/com.cpqa.crypto-agent.policy
if [[ ! -f "$source_policy" || -L "$source_policy" || -L "$target" ]]; then
    printf '%s\n' 'Missing or unsafe CPQA polkit policy file.' >&2
    exit 1
fi
if ! command -v pkaction >/dev/null || [[ ! -d /usr/share/polkit-1/actions ]]; then
    printf '%s\n' 'Install polkit and a desktop authentication agent first.' >&2
    exit 1
fi
install -o root -g root -m 0644 -- "$source_policy" "$target"
printf '%s\n' 'CPQA authentication policy installed. Run setup.sh as your normal user.'
