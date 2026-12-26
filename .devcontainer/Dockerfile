# Development container for building and running BOINC (libraries,
# client, boinccmd, Manager and server) on Linux. See devcontainer.json.
FROM mcr.microsoft.com/devcontainers/base:ubuntu-24.04

RUN apt-get update && export DEBIAN_FRONTEND=noninteractive \
    && apt-get install -y --no-install-recommends \
        autoconf automake build-essential libtool m4 pkg-config \
        libcurl4-openssl-dev libfmt-dev libssl-dev zlib1g-dev \
        libgtk-3-dev libnotify-dev libwxgtk3.2-dev libwxgtk-webview3.2-dev \
        libxss-dev \
        default-libmysqlclient-dev libzip-dev nlohmann-json3-dev \
        python3-setuptools \
        mariadb-server apache2 libapache2-mod-php php-cli php-curl php-gd \
        php-mbstring php-mysql php-xml python-is-python3 python3-mysqldb \
    && rm -rf /var/lib/apt/lists/*
