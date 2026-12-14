# Image for the BOINC server development container.
FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        apache2 \
        apache2-utils \
        autoconf \
        automake \
        build-essential \
        ca-certificates \
        cron \
        curl \
        gdb \
        git \
        inotify-tools \
        less \
        libapache2-mod-php \
        libcurl4-openssl-dev \
        libfmt-dev \
        libmariadb-dev \
        libmariadb-dev-compat \
        libssl-dev \
        libtool \
        libzip-dev \
        m4 \
        make \
        mariadb-client \
        nlohmann-json3-dev \
        php-cli \
        php-gd \
        php-mbstring \
        php-mysql \
        php-xml \
        php-xdebug \
        pkg-config \
        python-is-python3 \
        python3 \
        python3-mysqldb \
        python3-setuptools \
        rsync \
        sudo \
        supervisor \
        vim-tiny \
    && rm -rf /var/lib/apt/lists/*

# The user who builds the server and runs the project daemons.
# Apache (www-data) needs to read and write the project files.
RUN userdel -r ubuntu \
    && useradd --create-home --uid 1000 --shell /bin/bash boincadm \
    && usermod -aG adm boincadm \
    && usermod -aG boincadm www-data \
    && chmod 750 /home/boincadm \
    && mkdir /home/boincadm/projects \
    && chown boincadm:boincadm /home/boincadm/projects \
    && echo "boincadm ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/boincadm

# Apache: CGI for the scheduler, the project's httpd.conf once it exists,
# and PHP settings for development (no opcache delay).
COPY apache-boinc.conf /etc/apache2/conf-available/boinc.conf
COPY php-dev.ini /etc/php/8.3/apache2/conf.d/99-boinc-dev.ini
COPY php-dev.ini /etc/php/8.3/cli/conf.d/99-boinc-dev.ini
COPY xdebug-apache.ini /etc/php/8.3/apache2/conf.d/99-boinc-xdebug.ini
COPY xdebug-cli.ini /etc/php/8.3/cli/conf.d/99-boinc-xdebug.ini
RUN a2enmod cgi && a2enconf boinc

COPY supervisord.conf /etc/supervisor/conf.d/boinc.conf
COPY boinc-dev /usr/local/bin/boinc-dev

ENV USER=boincadm

CMD ["/usr/bin/supervisord", "-n", "-c", "/etc/supervisor/supervisord.conf"]
