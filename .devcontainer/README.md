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
rebuild of the container. To start again from scratch, delete the volumes
(from the host: `docker compose -f .devcontainer/docker-compose.yml down -v`)
and rebuild the container.

What happens at each step is in `devcontainer.json`:

- `updateContentCommand` builds the server in-tree, as in CI
  (`./configure --enable-server --disable-client --disable-manager`).
- `postCreateCommand` creates the project with `tools/make_project`, if it
  does not exist yet.
- `postStartCommand` starts the daemons (`bin/start`) and the cron job.

## Working on the code

The commands below run in the container. `$BOINC_PROJECT_ROOT` is the project
directory (`/home/boincadm/projects/boincdev`).

**PHP (`html/`)**: when a file changes, the `web-sync` process (run by
supervisord) copies the web files into the project with
`tools/upgrade --web_only` (in about half a second), so you only need to
reload the page.
Files that make_project generates or customizes (`index.php`,
`html/project/`, `schedulers.txt`, `.htaccess`) are not overwritten. Its
output is in `/var/log/supervisor/web-sync.log`.

**C++ (`sched`, `db`, `lib`, `tools`, ...)**: compile, install the programs
into the project with `tools/upgrade --server_only` and restart the daemons:

    make -j$(nproc) && (cd tools && yes | ./upgrade --server_only $BOINC_PROJECT_ROOT) \
        && (cd $BOINC_PROJECT_ROOT && bin/start)

The scheduler and the file upload handler are CGI programs, so the next
request uses the new binary.

**Logs**:

    tail -F $BOINC_PROJECT_ROOT/log_*/*.log /var/log/apache2/error.log

## Debugging PHP with Xdebug

Xdebug is installed and the VS Code extension `xdebug.php-debug` is added to
the container. `onCreateCommand` creates `.vscode/launch.json` from
`.devcontainer/vscode-launch.json` if it does not exist (`.vscode/` is in
`.gitignore`).

1. Start **Listen for Xdebug (BOINC web)** in the Run and Debug view.
2. Set breakpoints in `html/inc`, `html/user` or `html/ops`.
3. Open the page in the browser.

Apache runs the copy of the files in the project directory; the
`pathMappings` of the launch configuration map them to the sources in the
checkout. `html/user/index.php` is a copy of `html/user/sample_index.php`, so
breakpoints in `sample_index.php` are not hit.

Every web request connects to the debugger when it is listening, and runs
normally when it is not. Command line scripts only connect when asked, so the
cron tasks don't stop at breakpoints:

    cd ~/projects/boincdev/html/ops
    XDEBUG_TRIGGER=1 php some_script.php

## Notes

- The server is built in-tree, as in CI (`./configure --enable-server
  --disable-client --disable-manager`). If the checkout already has a
  `Makefile` from a different configuration, run `make distclean` first.
- On macOS, compiling on the shared folder is slower than on Linux.
- Port 8080 is fixed because the project's URL is stored in its configuration.
  To use another port, change it in `docker-compose.yml` (both `ports` and
  `BOINC_URL_BASE`), delete the volumes and rebuild the container.
