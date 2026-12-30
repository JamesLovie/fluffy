# How Fluffy works

```mermaid
flowchart LR
  S["Watch: logs, files, decoys"] --> R["Fixed rules: score the address"]
  R --> G{"Gate: is this block allowed?"}
  G -->|"clear attack, guard mode"| F["Firewall: time-limited block"]
  G -->|"anything else"| P["Person approves"]
  P --> G
  R -.->|"cleaned evidence"| M["Model: explains"]
  M -.->|"may suggest a block"| P
```

## Scoring

Each address collects points for different kinds of behaviour over 24 hours. A kind counts once, however often it happens. From 40 points it becomes an incident, from 70 Fluffy asks to block (or blocks, in guard mode), and 100 is critical.

| Behaviour | Points |
| --- | --- |
| Uses a decoy password, key or account | 100 |
| Signs in after 5 or more failures | 80 |
| Opens three or more decoy pages | 70 |
| Fails to sign in 10 times in 10 minutes | 70 |
| Fails to sign in 30 times in a day | 50 |
| Opens a decoy page | 40 |
| Asks for 25 missing pages in 5 minutes, or 80 in a day | 40 |
| Tries a known attack, such as a database command in an address | 30 for each kind |
| Names itself as a scanning tool | 20 |

Shared rule lists add points too. A matching rule is worth 10 to 40, and an address on a list 30. All lists together add at most 40, and points from a list never count towards a block without a person, unless you gave that list more trust.

These numbers are first guesses. They need testing against real attack tools and real traffic.

## Shared rule lists

`internal/lists` downloads, checks and matches lists.

- Downloads use https only, and a redirect cannot lead into your private network.
- A list is read in full before any of it is used. One bad rule refuses the whole list, and Fluffy keeps the last good copy.
- A signature is Ed25519 over the exact file. The key is remembered when you subscribe, so check it against the publisher's website, or pass it with `--key`.
- The version number of a list may not go down, so an old copy cannot be passed off as new.
- Addresses change hands. If a list cannot be refreshed for 14 days, its addresses are no longer used.
- There is no way for a list to say "ignore this". Only you can do that, on your own machine.

## What ARTEX taught us

[ARTEX](https://github.com/baarai/artex) is an open source tool that tests systems with AI agents. Three things in its code shaped Fluffy:

- **It can go slowly.** Its quiet setting is about two web requests a second, so Fluffy also counts over a whole day.
- **It looks for decoys written by an AI**, which tend to be slow and inconsistent. Fluffy's decoys are fixed templates.
- **It treats text from a target as data.** Fluffy does the same with text from an attacker, and does not rely on hidden messages to stop an agent.

## Limits built into the code

- A block always has a time limit, of at most seven days.
- Fluffy never blocks this machine's own addresses or anything on `never_block`. It asks before blocking an address inside your own network.
- In guard mode it makes at most 20 automatic blocks an hour, unless you change that.
- Every block is written to an action log first. If the log cannot be written, Fluffy does not block.
- The model has no tools, shell or keys. Its answer must fit a fixed form. All it can request is a block of the address in question.
- A model that says "harmless" changes nothing. Only a person can close an incident.
- Fluffy starts only programs from the system's own folders, and passes them no secrets.
- Commands reach a running Fluffy through a private file, not a network port.

## What could go wrong

| Risk | What Fluffy does | What remains |
| --- | --- | --- |
| Hostile text in logs fools the model | The model cannot act, and evidence is marked as untrusted | Its explanation can still be wrong |
| An attacker gets someone else blocked | User names in sign-in logs cannot fake an address. `X-Forwarded-For` is believed only from your proxy | People who share an address share its block |
| Fluffy locks you out | Watch mode by default, `never_block`, short blocks | Add your own address before you use guard mode |
| Someone takes over Fluffy | Few rights, no network port except the decoy | With full control of the machine, an attacker can switch Fluffy off |
| A shared list is wrong or hijacked | Lists hold data only and can only raise suspicion. Signed lists cannot be swapped or rolled back. Lists that match ordinary visitors or too much of the internet are refused, and one that matches two thirds of 30 or more visitors is set aside for an hour | A bad list can still waste your time with false alarms. An attacker with many addresses can cause a list to be set aside; Fluffy's own rules carry on |
| A shared list tries to talk to the model | The model is told only that a list matched, never the list's words | |
| The action log is altered | Each entry seals the one before. `fluffy audit` finds edits | Entries cut from the end, or a full rewrite, go unnoticed |
| A secret reaches a hosted model | Common key and password shapes are removed | Unusual ones can slip through. Use a local model to avoid this |

## Next

1. Run ARTEX against a lab server with Fluffy off, with rules only, and with a model, then publish the scores.
2. Install agreed kinds of updates after testing them on a copy, with a way back.
3. Add temporary web firewall rules, to shield a weak spot until its update is ready.
4. Read container and Kubernetes activity, not only logs.
