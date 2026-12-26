# Work of others

No third-party code is included in the source. The packages include one other program, llama.cpp, and `cnd-hub` includes test data made from the work of others. Checked on 24 December 2026.

## Used by the program

| Part | Licence | How it is used | Fits GPL 3.0 or later |
| --- | --- | --- | --- |
| Python and its standard library | PSF-2.0 | Runs the program | Yes |
| [cryptography](https://pypi.org/project/cryptography/) | Apache-2.0 or BSD-3-Clause | Signatures. Installed by the system | Yes |
| [Segno](https://pypi.org/project/segno/) | BSD | Draws the image for the phone app, central service only. Installed by the system | Yes |
| [llama.cpp](https://github.com/ggml-org/llama.cpp) | MIT | Runs Qwen, as a separate program inside the package `cnd`, unchanged and built from its source | Yes |
| [Qwen3.5](https://huggingface.co/Qwen), by Alibaba Cloud | Apache-2.0 | The language model. In no package. The setup downloads the file from the public registry of Ollama, or from a copy that the project names | Separate data |
| [Scapy](https://pypi.org/project/scapy/) | GPL-2.0-only | Only by `examples/make_pcap.py`, which makes test data. The program never loads it | Not with version 3 alone, so that one file is under GPL 2.0 or later |

Suricata, its attack signatures, Caddy, git and Ollama are separate programs or data. They are installed from their own sources and are not part of this work.

## Data

| Data | Licence | Where it appears |
| --- | --- | --- |
| [Ubuntu security notices](https://github.com/canonical/ubuntu-security-notices), by Canonical | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) | Weakness records hold package names and fixed versions taken from it. Changes made: reduced to those fields and to weaknesses on CISA's list |
| [Known Exploited Vulnerabilities](https://github.com/cisagov/kev-data), by CISA | CC0 | Decides which weaknesses become drafts |

The data above is not in the source or the packages. The central service downloads it, and it reaches users inside signed updates. The GPL does not cover it. Anyone who passes the weakness records on has to credit Canonical and keep CC BY-SA 4.0 for them.

The source and the packages also hold test data. Full credits and the licence notices are in `cnd/data/CREDITS.txt` and `cnd_hub/data/CREDITS.txt`.

| Data | Licence | Where it appears |
| --- | --- | --- |
| [CTU-SME-11](https://doi.org/10.5281/zenodo.7958259) and [IoT-23](https://doi.org/10.5281/zenodo.4743746), by the Stratosphere Laboratory | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) | Recorded traffic for testing behaviour patterns. Changes made: parts of both, reduced to hourly counts |
| [Emerging Threats Open](https://rules.emergingthreats.net/) | BSD | Names of signatures for the exam of AI instructions, without the rules |

The detector's built-in limits (`cnd/patterns.py`) were chosen partly by trying them on these recordings. None of them is in the source or the packages.

- Garcia, Sebastian. Malware Capture Facility Project. Retrieved from <https://stratosphereips.org>
- Stratosphere. (2015). Stratosphere Laboratory Datasets. Retrieved from <https://www.stratosphereips.org/datasets-overview>
- GeNIS, by GECAD (2025), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)

The other records come from the community. The terms for reusing them have not been chosen yet.
