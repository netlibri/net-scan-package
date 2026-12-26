# Install NetLibri on Ubuntu 24.04

```sh
sudo apt install ./cnd_0.9.4_amd64.deb && sudo cnd setup
```

That is all. On machines with at least 2 processor cores and 4 GB of memory, the setup asks one question: how much of them you want to lend for shared tests. Enter lends nothing. Everything else is chosen for you:

| Part | What it does |
| --- | --- |
| Sensor | Installs Suricata, a free network sensor, on the main network connection. It only listens. If you already have a Suricata log at the usual place, that is read instead and its settings are left alone |
| Community database | Receives updates and sends nothing about your network. If you downloaded the package from a project's website, the address is already filled in |
| Registration | Registers this installation with a random ID, without a name or email |
| Explanations | With 8 GB of memory or more, downloads the AI model Qwen in the background, 2.6 GB. Monitoring does not wait for it |

At the end it prints the dashboard address and an access code. Change anything later in Settings.

- To answer each question yourself: `sudo cnd setup --ask`
- To leave out the AI model: `sudo cnd setup --no-qwen`
- To answer the question about lending in advance: `sudo cnd setup --lend 1,2` for 1 core and 2 GB, or `--lend 0,0`

The dashboard opens only on the machine itself. From another computer, run this first and then open http://127.0.0.1:8470:

```sh
ssh -L 8470:127.0.0.1:8470 USER@MACHINE
```

## Daily use

| Page | What it is for |
| --- | --- |
| Overview | Whether monitoring works, and what needs a look |
| Flagged | Suspicious items, most certain first. Open one to say what you think, mute it and, if you contribute, to report it or give feedback |
| Experimental | What the pattern detector finds unusual, and where you teach it |
| Traffic | Connections and names seen in the last 24 hours |
| Community | Your rank, and what others reported and you can judge |
| Settings | What to check, how, what to lend, and off, receive only, or contribute |

`sudo cnd status` shows the same health information in the terminal. Updates arrive by themselves every 15 minutes. To fetch them now, press "Get updates now" in Settings or run `sudo cnd update`.

## Teaching the pattern detector

The detector looks for behaviour that is on no list, such as calls to a new address as even as a clock. It is new and makes
mistakes, so its findings stay on the Experimental page, without messages.

| You press | What happens |
| --- | --- |
| This is ordinary | That service is left out on that machine from then on. For a program that uses many addresses, its group of ports is |
| This is a problem | The address goes to Flagged, where you can report it |
| You missed this | The address is watched on all your machines at once. If a slightly more sensitive limit would have found it, and would have added at most one line to your last 30 days, the detector uses that limit from then on. Two wrong findings take it back |

If you contribute and report an address that a machine of yours called by a clock, the preview also shows how it did that: the port, the seconds between calls, the hours of a day, how even they were, and whether the address had a name. "Send both" sends these numbers with the report. "Send only the report" leaves them out. When at least three contributors report the same behaviour, it can become a pattern that also finds the program at other addresses.

The community can also send limits for the detector. If they lead to three findings that you call ordinary, and the built-in limits would not have, your machine goes back to the built-in ones.

After three weeks with at most one wrong finding in the last two, its findings are also shown on the Overview page. What it learns stays in
`/var/lib/cnd/learned.db` on this machine. Something that was already infected during the first seven days looks normal to it.

## Ranks, reviews and lending

Every rank has the same protection. A rank is a badge for what you do for others.

| Rank | Points | Days since approval | Also needed |
| --- | --- | --- | --- |
| Iron | - | - | Nothing. Every installation starts here |
| Silver | - | - | The administrator has approved you as a contributor |
| Gold | 30 | 30 | |
| Platinum | 120 | 120 | |
| Diamond | 240 | 180 | 50 decided reviews with 90% right, and the administrator confirms it |

You get 3 points for a report that proved right, 2 for a right review, and 1 or 2 for a weekly capacity check. A wrong report or review costs 3. Lent capacity gives at most half of your points. The administrator's decision settles what was right. After 90 days without contact you count as Silver.

**Reviews follow the ranks.** The administrator still decides about everything before it reaches others.

| Your rank | You review what these reported |
| --- | --- |
| Gold | Silver |
| Platinum | Gold and Silver |
| Diamond | Everyone, also other Diamonds |

Two members judge each report. If they disagree, someone who ranks above both is asked, and if there is nobody, the administrator decides. To review by rank you also need 10 right reports or reviews, and at least 80% of your decided ones right. Lent capacity doesn't count for this. At first hardly anybody has a high rank, so while fewer than 3 members could review a report, every contributor may.

**How to review.** The page Community lists the addresses and domains that wait for you. You say whether each is harmful, not harmful, or that you can't tell, which costs nothing. You don't see who reported it or with which rank, and they don't see your answer. A Gold member can work out that it was usually a Silver one. It also shows whether your own machines contacted it, which stays with you.

**Lending.** Shared tests use public recordings, never your traffic. They run with the lowest priority, keep to the cores and memory you set, and wait while a laptop runs on battery. They start once you are an approved contributor. For now the only shared work is one short check a week. It gives 1 point with at least 1 core and 2 GB, and 2 points with at least 4 cores and 8 GB.

## What is checked

| Check | How it works |
| --- | --- |
| Sensor alerts | Known attack signatures from Suricata |
| Community database | Contact with a published address or domain, now or in kept traffic |
| Contact after a scan | A machine of yours connects to an address that had been scanning it, and gets an answer |
| Behaviour patterns | Published limits, such as one machine trying 100 ports in an hour. Counted from traffic on this machine |
| Unusual behaviour (experimental) | Learns what is normal for each of your machines for seven days, then lists what is not. See below |
| Installed software | Ubuntu packages with a weakness that attackers are using, and the version that fixes it |
| Approval checks | Scheduled activity beyond what you approved. Off until you provide the files |

Direction decides what you see first:

- **Needs a look:** what your own machines started, and what cannot be told apart.
- **Less certain:** serious attack attempts sent to you from outside. Three or more alike share one line.
- **Routine scans from the internet:** strangers trying doors, which every reachable machine gets all day. They have their own list by kind, and you can still open one to report it.

This needs Suricata 7, which reports the direction. With an older sensor, incoming scans stay in the main list.

Each check can be switched off in Settings. Newly highlighted items are also written to the system log: `journalctl -u cnd-monitor`.

## Explanations, and Qwen

Every flagged item says in plain words what it means and what to check. That needs nothing extra.

An AI model called Qwen can add its own words, for the most important items and when you press a button. It runs on this machine, so nothing about your network goes anywhere. It needs a machine with 8 GB of memory and about 8 GB of free disk space, of which it uses 2.6 GB. It frees most of its memory after five idle minutes.

The setup downloads it in the background. A broken download carries on by itself, also after a restart, and the file is only used if its fingerprint matches the one we tested. The server it comes from sees your internet address, like any website.

```sh
sudo cnd qwen --download        # add it later, or after an upgrade
sudo cnd qwen --model FILE      # use a file that you already have
sudo cnd qwen --remove          # stop it, delete it, and do not bring it back
```

- Qwen decides nothing. It cannot flag, hide, send or change anything.
- It is given our explanation and the name of the signature, never an address or a name from your traffic.
- Its answer is checked by fixed rules, and not shown if it claims certainty, turns the direction around or brings numbers of its own.
- It can still be wrong. Its text is always marked, and stands below the facts.
- The instructions it works by can be improved through the signed updates. They are plain text for Qwen, tested before they are published, and cannot change the rules above. Settings shows which ones are in use. If answers written with them keep failing the checks, your machine goes back to the built-in ones by itself.

You can also switch it off in Settings.

## What is shared

Receiving updates needs no email and sends nothing about your network, though the central service sees your internet address, like any website. Your installation registers itself with a random ID. The service keeps that ID, the day it registered, the day of its last contact, its version and the capacity you offer, and deletes them 90 days after the last contact. Set the community to Off if you do not want this. When you ask to contribute, the random ID is deleted there, so that nobody can connect it with you. To contribute, you enter an email address, and a name if you like, and wait for the administrator to approve you.

Each report is shown in full before you send it. It holds the outside address or domain, the kind of activity, your assessment, the impact, the day and a rough count. Until the administrator decides, approved contributors may see the address or domain, the kind of activity, the day and roughly how many reported it, but not who. Feedback on a published record sends only the record number and your choice. "This explanation is wrong" sends the number of the instructions that Qwen used, and not the explanation. The list of installed software is never sent, and you cannot report that a weakness is present on your machine.

Private addresses, internal names and free text are refused by your machine and again by the central service. The outside address or domain itself can still say something about you, so check it before sending.

## What it cannot do

- It sees only traffic that passes this machine. To cover a whole network, install it on the gateway or feed it from a mirror port.
- It cannot read encrypted content. It works from addresses, names and sensor alerts.
- It flags. It never blocks.
- Traffic in the seconds around the daily log rotation can be lost by Suricata's own rotation.

## Remove

`sudo apt purge cnd` removes the program, settings, history and the AI model. Suricata keeps running, because you may want it. To remove that too: `sudo apt purge suricata` and delete `/etc/systemd/system/suricata.service.d/cnd.conf`.
