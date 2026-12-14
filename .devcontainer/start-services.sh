#!/bin/sh
# Start MariaDB and Apache inside the dev container (there is no init system).
set -e

sudo service mariadb start
sudo apache2ctl start 2>/dev/null || sudo apache2ctl restart

# Development DB account used by make_project, the web code and the daemons.
sudo mariadb -e "CREATE USER IF NOT EXISTS 'boinc'@'localhost' IDENTIFIED BY 'boinc';
                 GRANT ALL PRIVILEGES ON *.* TO 'boinc'@'localhost';"
