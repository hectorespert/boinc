# Development container for the BOINC server: build toolchain, Apache + PHP
# and the project daemons. MariaDB runs in its own container (compose.yaml).
#
# Same Ubuntu release as the host so binaries built in the shared source
# tree work on both sides.
FROM docker.io/library/ubuntu:26.04

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        autoconf automake libtool m4 make pkg-config g++ gdb git \
        ca-certificates curl sudo less vim-tiny procps \
        default-libmysqlclient-dev libssl-dev libcurl4-openssl-dev \
        libfmt-dev libzip-dev nlohmann-json3-dev zlib1g-dev \
        mariadb-client \
        apache2 libapache2-mod-php php-cli php-mysql php-gd php-xml \
        php-mbstring php-curl composer \
        python3 python-is-python3 python3-mysqldb python3-setuptools \
    && rm -rf /var/lib/apt/lists/*

# The image's default "ubuntu" user (uid 1000) runs the project, as boincadm
# would on a real server. Apache must be able to read and write its files.
RUN echo 'ubuntu ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/ubuntu \
    && chmod 0440 /etc/sudoers.d/ubuntu \
    && usermod -a -G ubuntu www-data \
    && chmod 0750 /home/ubuntu \
    && a2enmod cgi \
    && echo "ServerName localhost" > /etc/apache2/conf-enabled/servername.conf

USER ubuntu
ENV USER=ubuntu
