# Helping with Fluffy

Thank you. These help most:

- **Rules.** Add what you have seen to the community list, or publish your own. See [docs/sharing-rules.md](docs/sharing-rules.md).
- **Tests against real tools.** Try Fluffy against attack tools in your own lab, and tell us what it missed.
- **Fixes and ideas.** For anything large, open an issue first so nobody's work is wasted.

Before you open a pull request:

```sh
make test
go run ./cmd/fluffy lists check rules/*.toml
```

Three rules keep Fluffy safe, and changes must respect them:

1. The model explains and suggests. It never acts.
2. A shared list can raise suspicion, never lower it.
3. Fluffy does not attack back.

Found a security problem? Please report it privately, as [SECURITY.md](SECURITY.md) explains.

By contributing, you agree that your work is shared under the [Apache 2.0](LICENSE) licence.
