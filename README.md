# HackTrap

Two decoys on the internet, one fake Linux server and one fake AI server, and a live map of the people and bots that attack them.

> **Status: collecting.** Both traps have been online since 23 December 2026. Results will be added here after the run, with the real number of days.

**Website with live data:** https://aykan-ag.github.io/hacktrap/

![Website with simulated test data](docs/website-test-data.jpg)

*The picture shows simulated test data, not real attacks.*

## The question

Self-hosted AI servers are a new target. Do the same attackers go after normal servers and AI servers, or are these two different groups?

## How it works

```
 internet ──► port 22    ──► Linux trap (Cowrie) ─┐
          ──► port 11434 ──► AI trap (Python)    ─┤ log files
                                                  ▼
                              pipeline (Python): sort, count, remove addresses
                                                  ▼
                              data.json ──► website (JavaScript, runs elsewhere)
```

| Part | Folder | What it does |
|---|---|---|
| Linux trap | `server/cowrie.cfg` | [Cowrie](https://github.com/cowrie/cowrie), a well-known SSH honeypot. Attackers get a fake shell. |
| AI trap | `ai_trap/` | Looks like an open [Ollama](https://ollama.com) server. Fixed answers, no model, no outgoing connections. |
| Pipeline | `pipeline/` | Reads both logs, tells scans from attacks, maps them to MITRE ATT&CK and MITRE ATLAS, builds `data.json`. |
| Website | `site/` | World map, session replays, comparison of both traps. |
| Server setup | `infra/aws.yaml`, `server/` | Creates everything in AWS in one go and locks it down. |
| Tests | `tests/`, `.github/` | Every change builds the full server on a throwaway machine and attacks it. |

## What counts as an attack

- **Scan:** someone connected or only looked around.
- **Attack:** someone tried a password, typed a command, or tried to use, change or break the AI.
- Unclear cases count as scans. My own IP address is ignored.
- One SSH connection is one visit. Requests to the AI from one IP address with less than 30 minutes between them are one visit.

## Safety

- The traps never run at home, only on a rented server that holds nothing else.
- The only SSH on the server is the trap. I manage the server through AWS Session Manager, so there is no admin port to attack.
- The firewall inside the server stops both traps from starting any connection. The AWS firewall is a second layer and only lets web traffic out for updates and for publishing the data.
- The server may only write two things: `data.json` for the website and a private daily backup. It holds no keys.
- Files that attackers upload are deleted unopened within about two hours. I do not attack back.
- `server/check.sh` tests these promises on the running server, `tests/end_to_end.sh` tests them before every release.

## Privacy

- The website never receives full IP addresses. Visitors get a made-up name. The raw logs stay on the server and in a private backup.
- A password, user name or command is shown only if at least three IP addresses used it.
- A session replay is shown only after I approved it by hand.

## Limits

- The country of an IP address does not prove where an attacker is. Many use hacked or rented computers.
- The same software fingerprint means the same tool, not the same person.
- This is one server at one provider. Other places may see other attacks.
- Skilled attackers may recognize the traps.

## Prior work

The fake Ollama server was studied before in [OllamaDrama](https://arxiv.org/abs/2609.29757) (Elzer, Johansen, Vasilomanolakis, 2026): four honeypots, 84 days. HackTrap is much smaller. It runs an AI trap and a Linux trap side by side to compare them.

## Try it with simulated data

Needs Python 3.11 or newer. No packages to install.

```
python tools/make_test_data.py
python -m unittest discover tests
python -m http.server 8765 --bind 127.0.0.1 --directory site
```

Set `data-source` in `site/index.html` to `data.json`, then open http://localhost:8765. The page shows a banner because the data is simulated.

## Put it online

In the AWS CloudShell (Ubuntu server, about 10 minutes):

```
git clone https://github.com/Aykan-Ag/hacktrap.git && cd hacktrap
aws cloudformation deploy --stack-name hacktrap --template-file infra/aws.yaml \
  --capabilities CAPABILITY_IAM --parameter-overrides Repo=https://github.com/Aykan-Ag/hacktrap.git
aws cloudformation describe-stacks --stack-name hacktrap --query 'Stacks[0].Outputs' --output table
```

The server costs about $12.50 a month before tax (prices of December 2026). On `LastDay` (default 2027-01-23) it makes a last backup and deletes itself. With `Mail=you@example.com` AWS also writes to you when a month costs more than $14. To remove everything earlier: `aws cloudformation delete-stack --stack-name hacktrap` (the private backup stays until you delete it).

Then put `DataUrl` into `data-source` in `site/index.html`. Check your provider's rules before you run a honeypot.

## Use of AI

I built this project with Claude, an AI assistant that wrote most of the code and set up the server. I chose the project and decide what gets published.

## Credits

[IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0). Map shapes: Natural Earth via [world-atlas](https://github.com/topojson/world-atlas). Design: [Carbon Design System](https://carbondesignsystem.com) by IBM (Apache 2.0). This project is not connected to IBM.
