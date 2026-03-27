Javascript Drawterm AI port
============================

AI assisted to get it working, largely as a proof of concept for how capable different agents are. None of the new orgional work is mine.

***WARNING: PROBABLY INSECURE***

This is a version of [drawterm](http://drawterm.9front.org/) (a program for connecting to Plan 9 systems) which runs in a webbrowser.
To connect to the remote host, it uses Websockets, which means you need a proxy such as [websockify](https://github.com/novnc/websockify).

Jsdrawterm is written in Javascript, but it uses a bunch of C libraries from Plan 9 (for crypto and drawing routines) which need to be compiled to Webassembly.
Since the Javascript also deals with some of the crypto, it's probably horribly insecure and hackers will steal your cats.

How to install
---------------

Either build the Webassembly yourself or download it from [the release page](https://github.com/aiju/jsdrawterm/releases).

- Copy the files to your webserver.
- Edit `config.js` to taste.
- Start a Websockets proxy:

```
websockify 1234 YOUR_SERVER:17019
websockify 1235 YOUR_SERVER:567
```

- Enjoy.

Quick local setup (recommended)
--------------------------------

Instead of running `python -m http.server`, use the helper script which:
- Starts `websockify` for rcpu/ncpu/auth as configured
- Writes `config.local.js` with matching `ws://` URLs
- Serves `.wasm` with the correct MIME type

Example:

```
./jsdrawterm_user_server_setup YOUR_SERVER --no-auth --user USER --domain DOMAIN.TLD
```

Open `http://localhost:8000/drawterm.html` afterwards.

How to build
-------------

With emscripten installed, a simple `make` will build the `blob.js` and `blob.wasm` files.
The release includes the `js`, `html`, `wasm` and `jpg` files.


On the plan9 system:
create /rc/bin/service/tcp80
```#!/bin/rc
exec /rc/bin/rc-httpd/rc-httpd >[2]/sys/log/www
```
and make it executable


edit /rc/bin/rc-httpd/select-handler
Near the bottom, add
```
if (~ $SERVER_NAME YOUR_SERVER.COM){
      PATH_INFO=$location
      FS_ROOT=/usr/YOUR_USER/www/jsdrawterm
      exec static-or-index
}
```

all of the js, wasm and drawterm.html should be in the $HOME/www/jsdrawterm/ directory.
so should the faviocon.ico and loading.jpg.
