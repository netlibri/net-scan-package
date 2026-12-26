# NetLibri

A network monitor for small organisations and home labs.

It watches a network through Suricata, flags suspicious activity, learns what is normal, and explains what it finds in plain words, on your own machine. Users can share what they find through a central database, where every record is reviewed before it reaches others. NetLibri flags and never blocks.

Website and ready-made package: [netlibri.org](https://netlibri.org). How to install and use it: [docs/INSTALL.md](docs/INSTALL.md).

**Status:** version 0.9.4, a beta for testing purposes only. It has had no independent security review, so do not rely on it alone.

## What is in this source

Everything for the program that you install, the package `cnd`: the monitor, the dashboard, the learning detector, the explanations, and the scripts that build the package.

The central service, which collects reports and signs the updates, is a separate program and is not published. The monitor works without it if you set the community to Off. What the monitor sends to it and accepts from it is in `cnd/hubclient.py`, `cnd/community.py`, `cnd/records.py`, `cnd/guidance.py` and `cnd/packs.py`.

`THIRD-PARTY.md` and the copyright text in `packaging/build-deb.sh` are the same as in the package 0.9.4. They also name the package `cnd-hub` and the folder `cnd_hub`, which belong to the central service and are not here.

## Try it from source

Needs Python 3.11 or later and `python3-cryptography`.

```sh
python3 -m unittest                    # the tests
python3 -m cnd demo                    # approval check on a sample log
python3 -m experiments.four_sites      # simulated community exchange
```

## Build the package

On Ubuntu 24.04. The first command downloads the source of [llama.cpp](https://github.com/ggml-org/llama.cpp), the engine that runs the AI model, checks it and builds it. It needs `cmake`, `g++` and `curl`.

```sh
bash packaging/build-engine.sh ENGINE_FOLDER
SERVICE=packaging/service.json bash packaging/build-deb.sh OUTPUT_FOLDER ENGINE_FOLDER
```

`packaging/service.json` holds the address and public signing key of the service at netlibri.org, as in the package on the website. Leave `SERVICE=` out for a package that asks for them. Leave `ENGINE_FOLDER` out for a package without the AI model's engine.

## Approval checks on saved logs

This part works without the live service. It compares alerts with what was approved at the time, and cites the exact log record.

1. In a copy of `examples/site.json`, name your sensor and list which Suricata signature ids mean `inventory`, `backup` or `monitoring` at your site.
2. In a copy of `examples/approvals.json`, list what was approved. `records_cover` is the period for which this list is complete. Outside it, the answer is "not enough evidence" and never "violation".
3. Run the check:

```sh
python3 -m cnd check --eve eve.json.1 --eve eve.json --sensor gw-1 \
  --site site.json --approvals approvals.json --state state.db
```

Add `--json` for the full evidence, `--since` and `--until` to test whether history reaches a period, and `--explain` for a separate, older draft from Qwen through Ollama on the same machine. Only the inventory check is built in so far.

| Result | Meaning |
| --- | --- |
| EXPECTED | Every event matched an approval in force at that moment |
| REVIEW | At least one event did not. This is not a finding of compromise |
| NOT ENOUGH EVIDENCE | Approval records or log fields are missing |

Other commands: `label` records your own decision, `history` shows corrections and the audit trail, `prune` removes old retained records, and `preview` prints what a community report would contain. That command never sends it. Only the dashboard can, after you confirm.

## Good to know

- The state file holds copies of the raw alerts, so protect it like the logs.
- Alerts that no check covers are counted in each result. Zero findings does not mean the network is safe.
- Repeated identical lines count as one event.
- Notifications are printed once. Open exceptions stay in every later report until corrected.

## Layout

`cnd/` the program (`live.py` monitoring, `patterns.py` and `learn.py` the detector, `dashboard.py` the dashboard, `analyst.py` explanations and Qwen, `model.py` its download, `setup.py` the setup), `tests/` tests, `experiments/` simulation, benchmarks and the making of test data, `baseline/` the original demonstration, `docs/` the guide, `packaging/` package builder.

## Security faults

Please report them privately to the email address in the [privacy notice](https://netlibri.org/privacy.html), and not in public.

## Licence

Copyright (C) 2026 the NetLibri contributors.

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. It is distributed in the hope that it will be useful, but without any warranty. See [LICENSE](LICENSE).

The licence covers the code. Data from others keeps its own terms, and so do the programs this one works with. See [THIRD-PARTY.md](THIRD-PARTY.md). Code you contribute is accepted under the same licence.
