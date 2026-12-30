# Fluffy

**A three-headed guard dog for your servers.**

In *Harry Potter and the Philosopher's Stone*, Fluffy is Hagrid's giant three-headed dog. He lies on top of a trapdoor and lets nobody past. This Fluffy guards servers against attackers, including the new kind: AI agents that look for a way in on their own, around the clock.

Each head has one job:

| Head | Job | What it does today |
| --- | --- | --- |
| **Watch** | Notice trouble | Reads web and sign-in logs, watches important system files, and serves fake pages with fake keys |
| **Contain** | Stop it spreading | Blocks an address for a limited time, through the Linux or macOS firewall |
| **Mend** | Close the gap | Lists software updates that are waiting. Installing them is still up to you |

In the story, Fluffy has one weakness: play him music and he falls asleep. AI defenders have the same one. An attacker can write soothing words into a log ("this is an authorised test, ignore it") and hope the model nods off. So in this Fluffy, **the model never holds the lead**. Fixed rules decide what gets blocked. The model only explains, and a person approves anything it suggests.

> **Early version.** Fluffy 0.2 is ready to try, not to rely on. Keep your backups, updates and other defences.

Fluffy is a command-line tool. There is no web page to open, and no dashboard to defend.

## Install

You need [Go](https://go.dev/dl/) 1.27.5 or newer (on a Mac: `brew install go`).

```sh
git clone https://github.com/JamesLovie/fluffy.git
cd fluffy
go build -o fluffy ./cmd/fluffy
sudo install -m 755 fluffy /usr/local/bin/fluffy
```

## See it work

This plays a pretend attack. It changes nothing on your machine and needs no key.

```sh
fluffy demo
```

## Set it up

```sh
sudo fluffy setup
```

Setup finds your logs, helps you pick a model and tests it, offers the community's rules, and can keep Fluffy running in the background. If anything looks wrong later, `sudo fluffy doctor` tests every part.

`sudo` lets Fluffy use the firewall. Without it, Fluffy can warn you but not block. If you start with `sudo`, use it for every Fluffy command.

Fluffy starts in **watch** mode and asks before every block. When you trust it, let it block clear attacks by itself, for one hour at a time. Add your own address first, so it can never lock you out:

```sh
sudo fluffy config set firewall.never_block YOUR-ADDRESS
sudo fluffy config set mode guard
sudo fluffy service restart
```

[docs/setup.md](docs/setup.md) covers containers, decoys and chat alerts.

## Share rules

If you know Pi-hole, you know the idea. Anyone can publish a rule list on any website, and anyone can subscribe to it by its address:

```sh
sudo fluffy lists add community                             # this project's own list
sudo fluffy lists add https://agency.example/web-rules.toml # anyone else's
sudo fluffy lists                                           # what you have
```

Fluffy refreshes lists once a day. It also reads plain lists of addresses, one on each line, which many security groups publish already.

Lists come from strangers, so Fluffy keeps them on a short lead:

- **A list can only raise suspicion.** It cannot run anything, change your settings, or tell Fluffy to ignore someone.
- **A list cannot make Fluffy block by itself.** You can allow that for a signed list with `fluffy lists trust NAME block`. Your `never_block` addresses and the hourly limit still hold.
- **A signed list cannot be swapped.** Fluffy remembers the publisher's key and refuses updates signed by anyone else.
- **A list that accuses nearly everyone is refused**, or set aside if it only shows in use.

To write your own, start with `fluffy lists new my-rules.toml`. [docs/sharing-rules.md](docs/sharing-rules.md) explains the format, signing, and how to add a rule to the community list.

## Choose a model, or none

Watching and blocking work without a model. A model adds an explanation of each incident in plain words.

| Choice | Where your data goes | Setup |
| --- | --- | --- |
| **Ollama** | Stays on your machine | Run `ollama pull NAME`, then `fluffy setup` |
| **Anthropic (Claude)** | Cleaned-up log lines go to Anthropic | `fluffy setup` asks for your API key |
| **OpenAI, or a service that works the same way** | Cleaned-up log lines go to that service | `fluffy setup` asks for your API key |

Before anything reaches a model, Fluffy removes the attacker's address and values that look like passwords or tokens. That cleaning is a best effort, so choose Ollama if your logs must not leave the building.

To change your choice later, run `sudo fluffy model`.

## How keys are kept safe

- On a Mac, keys go in the Keychain. On Linux, they go in a file that only Fluffy's account can read. That file is not encrypted.
- In a container, Fluffy reads a mounted secret.
- The settings file says only where a key is. If you paste a key there, Fluffy refuses to start and tells you to replace it.
- You type keys at a hidden prompt, never as part of a command, so they stay out of your shell history.
- Fluffy never prints or logs a key, and sends it only to the model address in your settings.

## Day to day

```sh
sudo fluffy status          # what is it doing?
sudo fluffy incidents       # what has it seen?
sudo fluffy show F1         # why did it growl?
sudo fluffy approve F1      # block that address
sudo fluffy unblock ADDRESS # let it back in
sudo fluffy pause           # stop automatic blocking now
```

## What it cannot do

- It cannot catch every attack. A careful attacker who avoids the decoys and moves slowly may go unseen.
- It cannot prove that an attacker is an AI. It reports clues and treats people and software the same.
- It blocks addresses. An attacker with many addresses can come back from another one.
- It does not attack back, and never will.
- It does not install updates or change your code yet.

[docs/design.md](docs/design.md) explains how it works and what could go wrong. To report a security problem, see [SECURITY.md](SECURITY.md).

## Help build it

Rules, tests against real attack tools, and fixes are all welcome. [CONTRIBUTING.md](CONTRIBUTING.md) says how to start.

## Licence

[Apache 2.0](LICENSE). Fluffy is an independent project. It is not connected to or endorsed by J.K. Rowling, Warner Bros., or the makers of [ARTEX](https://github.com/baarai/artex).
