# Sharing rules

A rule list is one text file on a website. Anyone who has its address can subscribe. No account or approval is needed, so a national agency, a company and a hobbyist all publish the same way.

## Write a list

```sh
fluffy lists new my-rules.toml
```

```toml
fluffy_rules = 1
name = "Example Agency web attacks"
publisher = "Example Agency"
version = 1
expires = 2027-12-31

[[rule]]
id = "wordpress-backup"
why = "looked for a leftover copy of the WordPress settings"
path_contains = ["/wp-config.php.bak"]
examples = ["/wp-config.php.bak"]
points = 40

[[addresses]]
why = "guessed passwords on our mail servers"
ranges = ["192.0.2.7"]
```

| Field | Meaning |
| --- | --- |
| `version` | Raise it with every change. Fluffy refuses a list that goes back |
| `expires` | Optional. Fluffy stops using the list after this day |
| `id` | Small letters, digits and dashes. Each rule needs its own |
| `why` | Finishes the sentence "this visitor…". Plain words, no links |
| `path_contains` | Text in the web address. Capital letters and web encoding do not matter |
| `agent_contains` | Text in the program name that the visitor gives. If a rule has both kinds, both must match |
| `examples` | Addresses the rule must catch. They are tested when the list is read |
| `points` | 10 for a hint, up to 40 for something worth a look by itself |
| `link` | Optional. Where to read more, starting with `https://` |

`about`, `homepage` and `license` are optional.

Then look for mistakes:

```sh
fluffy lists check my-rules.toml
```

A good rule matches something that ordinary visitors never do. Fluffy refuses rules that match everyday pages or browsers, but it does not know your readers' websites. Think of what a normal site might really use. Publish an address only if you saw it attack, and remove it when it stops: addresses change hands, and in some countries they count as personal data.

## Sign it

Signing is optional, but subscribers can let only signed lists block. This needs Fluffy set up on the machine where you sign.

```sh
sudo fluffy lists sign my-rules.toml
```

The first time, this makes a key and stores it with Fluffy's other keys. It then writes `my-rules.toml.sig` and prints your publisher key, which starts with `fluffy1-`. Show that key on your website, away from the list itself, so people can compare it.

Sign again after every change. If you lose the key, your subscribers must remove the list and add it again.

## Publish it

Put both files side by side on any website that uses https, such as a GitHub repository. Then tell people to run:

```sh
sudo fluffy lists add https://agency.example/my-rules.toml --key fluffy1-...
```

If you only want to share addresses, a plain file with one address or range on each line works too.

## Add a rule to the community list

The project's own list is [rules/community.toml](../rules/community.toml). To add to it:

1. Add your rule, with at least one example and a link if there is one.
2. Raise `version`.
3. Run `fluffy lists check rules/community.toml`.
4. Open a pull request and say where you saw this attack. Leave out real victims and private details.

The community list takes rules, not addresses, because nobody can check a stranger's claim about an address.
