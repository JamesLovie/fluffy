# Setting up Fluffy

## Keep it running

`sudo fluffy setup` offers this. To do it later:

```sh
sudo fluffy service install
sudo fluffy service logs
```

`fluffy service` also takes `start`, `stop`, `restart` and `remove`. After you update Fluffy, run `sudo fluffy service install` again.

On Linux this uses systemd, and you need `nftables`, which most current systems include. Fluffy adds one table of its own, called `fluffy`, and leaves your other rules alone.

If other accounts can change `/usr/local/bin`, the background copy goes in `/usr/lib/fluffy` instead.

On a Mac this uses launchd. The background copy lives in `/Library/Application Support/Fluffy/bin`, because on some Macs an ordinary account can change `/usr/local/bin`. Fluffy uses the firewall built into macOS (`pf`), in a section of its own. It does not edit `/etc/pf.conf`. On a Mac, blocks are lifted while Fluffy is stopped and come back when it starts.

A home Mac that runs no website and has Remote Login off gives attackers little to touch. Fluffy then mostly watches important system files.

## Run in a container on Linux

```sh
cd deploy
sudo chown root fluffy.container.toml   # then edit it: check the log paths
sudo docker compose up -d
sudo docker compose exec fluffy fluffy status
```

The container shares the host's network and may change its firewall, because that is Fluffy's job. It gets no other special rights, and it reads the host's logs and settings without being able to change them. Docker on a Mac runs inside a small Linux machine, so a container there cannot guard the Mac itself. Run Fluffy directly instead.

For a hosted model, save the key in `deploy/secrets/model_key`, run `sudo chown root` and `sudo chmod 600` on it, and uncomment the `secrets` lines in `docker-compose.yml`.

## Use the decoys

The decoy listens on `127.0.0.1:8088`, where outsiders cannot reach it. Your web server passes a few tempting addresses to it. For nginx, add this inside your `server` block:

```nginx
location ~ ^/(\.env$|\.git/config$|backup/config\.yml$|internal/admin(/|$)|internal/api/v1(/|$)) {
    proxy_pass http://127.0.0.1:8088;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

Leave out any address that your site really uses. The `X-Forwarded-For` line matters: without it, every visit seems to come from your own server.

The decoy hands out a fake user name, password and key that are unique to your install. Fluffy also looks for them in your ordinary logs. If anyone tries to sign in with the fake user name over SSH, Fluffy knows they read the decoy.

## If your site sits behind a proxy or CDN

Your web log must show the visitor's address, not the proxy's. In nginx, use the `real_ip` module. Then add the proxy's address ranges to `never_block`, because blocking the proxy would cut off everyone.

## Send alerts to a chat

Create an incoming webhook in Slack, Mattermost or a similar tool. Then:

```sh
sudo fluffy key set webhook      # paste the webhook address
```

Then run `sudo fluffy config set alerts.webhook store:webhook` and restart Fluffy.

## Remove Fluffy

Run `sudo fluffy service remove`, then `sudo fluffy uninstall-firewall`. Delete `/usr/local/bin/fluffy`, `/etc/fluffy`, and `/var/lib/fluffy` (on a Mac, `/Library/Application Support/Fluffy`). Remove stored keys first with `sudo fluffy key delete NAME`.
