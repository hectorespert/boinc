# BOINC server development container

A development environment for the BOINC server (scheduler, daemons and web
site) that runs on Linux, macOS and Windows with Docker. It is meant for local
development only: passwords are fixed and the site is published on localhost.

It has two services:

- `db`: MariaDB, with root password `boinc`.
- `boinc`: Ubuntu 24.04 with the build tools, Apache and PHP. It compiles
  the server from this checkout (mounted at `/workspaces/boinc`) and runs a
  test project called `boincdev` in `/home/boincadm/projects/boincdev`.

## Usage

Open the repository in VS Code and run **Dev Containers: Reopen in Container**
(or use `devcontainer up --workspace-folder .` with the
[devcontainer CLI](https://github.com/devcontainers/cli)).
The first start compiles the server and creates the project, which takes a few
minutes. Then:

- Web site: http://localhost:8080/boincdev/
- Admin pages: http://localhost:8080/boincdev_ops/ (user `admin`, password `admin`)
- Scheduler URL: http://localhost:8080/boincdev_cgi/cgi

The project and the database are kept in Docker volumes, so they survive a
rebuild of the container. `boinc-dev reset-project` creates them again from
scratch.

## Working on the code

The `boinc-dev` command (in the container) has the common tasks; run
`boinc-dev help` for the full list.

**PHP (`html/inc`, `html/user`, `html/ops`)**: changes are copied into the
project automatically (the `web-sync` process watches the files), so you only
need to reload the page. Files that make_project generates or customizes
(`html/project/`, `schedulers.txt`, `.htaccess`) are not overwritten.
Translations (`.po` files) are not synchronized: run
`cd ~/projects/boincdev/html/ops && ./update_translations.php` after changing
them.

**C++ (`sched`, `db`, `lib`, `tools`, ...)**: run `boinc-dev reload-server` to
compile, install the programs into the project and restart the daemons.
`boinc-dev watch-server` does this every time a source file changes.
The scheduler and the file upload handler are CGI programs, so the next
request uses the new binary.

**Logs**: `boinc-dev logs` follows the daemon logs and the Apache error log.

## Notes

- The server is built in-tree, as in CI (`./configure --enable-server
  --disable-client --disable-manager`). If the checkout already has a
  `Makefile` from a different configuration, run `make distclean` first.
- On macOS, compiling on the shared folder is slower than on Linux.
  PHP changes are picked up immediately.
- Port 8080 is fixed because the project's URL is stored in its configuration.
  To use another port, change it in `docker-compose.yml` (both `ports` and
  `BOINC_URL_BASE`) and run `boinc-dev reset-project`.
