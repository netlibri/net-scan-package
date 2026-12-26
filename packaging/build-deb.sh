#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the package cnd for Debian and Ubuntu.
# Usage: packaging/build-deb.sh OUTPUT_DIRECTORY [ENGINE_DIRECTORY]
# Without the engine from build-engine.sh, the package runs on every processor but has no explanations by Qwen.
# SERVICE=FILE puts the address and signing key of a central service into the package, so that its setup asks for neither.
set -euo pipefail
umask 022
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(stat -c %Y "$(dirname "$0")/../pyproject.toml")}  # The same source gives the same package.
out=$(realpath -m "$1"); service=${SERVICE:+$(realpath "$SERVICE")}; engine=${2:+$(realpath "$2")}; arch=all; [ -z "$engine" ] || arch=$(cat "$engine/architecture"); cd "$(dirname "$0")/.."; mkdir -p "$out"
version=$(sed -n 's/^version = "\(.*\)"/\1/p' pyproject.toml)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT

control() { # package, depends, description, long description
  mkdir -p "$work/$1/DEBIAN"
  install -D -m 644 LICENSE "$work/$1/usr/share/doc/$1/LICENSE"
  install -m 644 THIRD-PARTY.md "$work/$1/usr/share/doc/$1/"
  cat > "$work/$1/usr/share/doc/$1/copyright" <<'C'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: NetLibri

Files: *
Copyright: 2026 the NetLibri contributors
License: GPL-3+

Files: usr/lib/cnd/cnd/patterns.py
Copyright: 2026 the NetLibri contributors
License: GPL-3+
Comment: The built-in limits were chosen partly by trying them on recordings that are not included:
 Garcia, Sebastian. Malware Capture Facility Project. Retrieved from https://stratosphereips.org
 Stratosphere. (2015). Stratosphere Laboratory Datasets. Retrieved from https://www.stratosphereips.org/datasets-overview
 GeNIS, by GECAD (2025), CC BY 4.0, https://creativecommons.org/licenses/by/4.0/

Files: usr/share/cnd/examples/make_pcap.py
Copyright: 2026 the NetLibri contributors
License: GPL-2+

Files: usr/lib/cnd/cnd/data/* usr/lib/cnd/cnd_hub/data/*
Copyright: Emerging Threats, and the Stratosphere Laboratory
License: BSD-3-clause and CC-BY-4.0
 The credits and the full notices are in CREDITS.txt in each of these folders.

License: GPL-3+
 This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as
 published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
 It comes without any warranty. The full text is in the file LICENSE beside this one.

License: GPL-2+
 As above, but version 2 or any later version. The text of version 2 is in /usr/share/common-licenses/GPL-2.
C
  printf 'Package: %s\nVersion: %s\nArchitecture: %s\nMaintainer: NetLibri project <noreply@example.invalid>\nDepends: %s\nSection: net\nPriority: optional\nDescription: %s\n %s\n' \
    "$1" "$version" "$5" "$2" "$3" "$4" > "$work/$1/DEBIAN/control"
}
wrapper() { # package, command, module
  mkdir -p "$work/$1/usr/bin"
  printf '#!/bin/sh\nPYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/usr/lib/cnd exec /usr/bin/python3 -m %s "$@"\n' "$3" > "$work/$1/usr/bin/$2"
  chmod 755 "$work/$1/usr/bin/$2"
}

p=$work/cnd
control cnd "python3 (>= 3.11), python3-cryptography (>= 40), adduser, iproute2${engine:+, libc6 (>= 2.39), libstdc++6 (>= 14), libgomp1}" "NetLibri, network monitoring with a shared threat database" \
  "Watches a Suricata log, flags suspicious activity and shows it in a local dashboard." "$arch"
wrapper cnd cnd cnd
mkdir -p "$p/usr/lib/cnd" "$p/usr/lib/systemd/system" "$p/usr/share/cnd"
cp -r cnd "$p/usr/lib/cnd/"; find "$p" -name __pycache__ -prune -exec rm -rf {} +
cp packaging/deb/cnd-monitor.service packaging/deb/cnd-rules.* packaging/deb/cnd-share.* "$p/usr/lib/systemd/system/"
cp -r examples "$p/usr/share/cnd/examples"
if [ -n "$service" ]; then install -m 644 "$service" "$p/usr/share/cnd/hub.json"; fi
if [ -n "$engine" ]; then
  mkdir -p "$p/usr/lib/cnd-qwen"; cp "$engine"/lib/* "$p/usr/lib/cnd-qwen/"
  cp packaging/deb/cnd-qwen.service packaging/deb/cnd-model.service "$p/usr/lib/systemd/system/"
  install -m 644 "$engine/copyright" "$p/usr/share/doc/cnd/copyright.llama.cpp"
fi
cat > "$p/DEBIAN/postinst" <<'S'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
  getent passwd cnd >/dev/null || adduser --system --group --no-create-home --home /var/lib/cnd --quiet cnd
  install -d -o root -g cnd -m 2770 /etc/cnd
  install -d -o cnd -g cnd -m 0750 /var/lib/cnd
  if [ -e /usr/lib/cnd-qwen/llama-server ]; then
    getent passwd cnd-qwen >/dev/null || adduser --system --group --no-create-home --home /var/lib/cnd-qwen --quiet cnd-qwen
    install -d -o cnd-qwen -g cnd-qwen -m 0755 /var/lib/cnd-qwen
  fi
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl try-restart cnd-monitor cnd-qwen || true
    if [ -e /etc/cnd/config.json ]; then systemctl enable -q --now cnd-share.timer || true; fi  # It does nothing until capacity is lent.
  fi
  if grep -qs /opt/cnd /usr/local/bin/cnd; then
    echo "The earlier demo version hides this one. Remove it with: sudo rm -r /usr/local/bin/cnd /opt/cnd"
  fi
  if [ ! -e /etc/cnd/config.json ]; then echo "Installed. To start, run: sudo cnd setup"
  elif [ -e /usr/lib/cnd-qwen/llama-server ] && [ ! -e /var/lib/cnd-qwen/model.gguf ] && [ ! -e /var/lib/cnd-qwen/model.part ] && [ ! -e /var/lib/cnd-qwen/declined ] &&
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/usr/lib/cnd python3 -c 'import sys; from cnd import model; sys.exit(bool(model.why_not()))'; then  # Only where it can run.
    echo "NetLibri can now explain flagged items with an AI model on this machine. To add it (2.6 GB): sudo cnd qwen --download"
  fi
fi
S
cat > "$p/DEBIAN/prerm" <<'S'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then systemctl disable --now cnd-monitor cnd-rules.timer cnd-share.timer cnd-model cnd-qwen 2>/dev/null || true; fi
S
cat > "$p/DEBIAN/postrm" <<'S'
#!/bin/sh
set -e
if [ "$1" = purge ]; then
  rm -rf /etc/cnd /var/lib/cnd /var/lib/cnd-qwen
  if [ -e /etc/systemd/system/suricata.service.d/cnd.conf ]; then
    echo "The sensor Suricata is left running. To remove it too: sudo apt purge suricata && sudo rm /etc/systemd/system/suricata.service.d/cnd.conf"
  fi
fi
if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
S

pack() { # package
  chmod 755 "$work/$1/DEBIAN/"p*
  dpkg-deb --root-owner-group -Zxz --build "$work/$1" "$out/$1_${version}_$arch.deb" >/dev/null
  echo "$out/$1_${version}_$arch.deb"
}
pack cnd
if [ -e packaging/central.sh ]; then . packaging/central.sh; fi  # The central service, not in the public source.
