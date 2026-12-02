#!/bin/bash

set -e

echo "
  ______                       _  __     _ 
 |__  / |__   ___  _ __   __ _| |/ /   _(_)
   / /| '_ \ / _ \| '_ \ / _\` | ' / | | | |
  / /_| | | | (_) | | | | (_| | . \ |_| | |
 /____|_| |_|\___/|_| |_|\__, |_|\_\__,_|_|
                         |___/             
"

ROLE="master"
INIT_LOCAL_MYSQL="off"
INIT_LOCAL_REDIS="off"
MYSQL_USER="zhongkui_mac"
REDIS_PORT="16381"
REDIS_PASSWORD="Push@789"
REDIS_DB="0"
PHP_SUPPORT="on"
FRESH_INSTALL="off"
LISTEN_PORT=""
WAF_REQUEST_HOOKS=on
OPENRESTY_WORKER_CONFIG=/etc/zhongkui-openresty/node.conf
OPENRESTY_WORKER_ENABLED=on
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SRC_DIR="/usr/local/src"
if [ -f "$SCRIPT_DIR/conf/system-node.json" ] && [ ! -f "$SCRIPT_DIR/conf/system-master.json" ]; then
    ROLE=node
fi

while [ $# -gt 0 ]; do
    case "$1" in
        --no-waf)
            WAF_REQUEST_HOOKS=off
            shift
            ;;
        --openresty-worker-config)
            OPENRESTY_WORKER_CONFIG="${2:?--openresty-worker-config requires a file}"
            shift 2
            ;;
        --no-openresty-worker)
            OPENRESTY_WORKER_ENABLED=off
            shift
            ;;
        --listen-port)
            LISTEN_PORT="${2:?--listen-port requires a port}"
            shift 2
            ;;
        --listen-port=*)
            LISTEN_PORT="${1#*=}"
            shift
            ;;
        --role)
            ROLE="$2"
            shift 2
            ;;
        --role=*)
            ROLE="${1#*=}"
            shift
            ;;
        --init-local-mysql)
            INIT_LOCAL_MYSQL="on"
            shift
            ;;
        --init-local-redis)
            INIT_LOCAL_REDIS="on"
            shift
            ;;
        --php)
            if [ $# -lt 2 ]; then
                echo -e "\033[31m[--php 需要指定 on 或 off]\033[0m"
                exit 1
            fi
            PHP_SUPPORT="$2"
            shift 2
            ;;
        --php=*)
            PHP_SUPPORT="${1#*=}"
            shift
            ;;
        --fresh)
            FRESH_INSTALL="on"
            shift
            ;;
        --mysql-user)
            if [ $# -lt 2 ]; then
                echo -e "\033[31m[--mysql-user 需要指定账号]\033[0m"
                exit 1
            fi
            MYSQL_USER="$2"
            shift 2
            ;;
        --mysql-user=*)
            MYSQL_USER="${1#*=}"
            shift
            ;;
        --redis-port)
            if [ $# -lt 2 ]; then
                echo -e "\033[31m[--redis-port 需要指定端口]\033[0m"
                exit 1
            fi
            REDIS_PORT="$2"
            shift 2
            ;;
        --redis-port=*)
            REDIS_PORT="${1#*=}"
            shift
            ;;
        --redis-password)
            if [ $# -lt 2 ]; then
                echo -e "\033[31m[--redis-password 需要指定密码]\033[0m"
                exit 1
            fi
            REDIS_PASSWORD="$2"
            shift 2
            ;;
        --redis-password=*)
            REDIS_PASSWORD="${1#*=}"
            shift
            ;;
        --redis-db)
            if [ $# -lt 2 ]; then
                echo -e "\033[31m[--redis-db 需要指定库号]\033[0m"
                exit 1
            fi
            REDIS_DB="$2"
            shift 2
            ;;
        --redis-db=*)
            REDIS_DB="${1#*=}"
            shift
            ;;
        -h|--help)
            echo "  --no-waf  Install without WAF request hooks; keep cluster and admin services."
            echo "Node: --openresty-worker-config FILE (default /etc/zhongkui-openresty/node.conf) or --no-openresty-worker"
            echo "Usage: ./install.sh [--role master|node] [--php on|off] [--fresh] [--init-local-mysql] [--mysql-user USER] [--init-local-redis] [--redis-port PORT] [--redis-password PASSWORD] [--redis-db DB]"
            exit 0
            ;;
        *)
            echo -e "\033[31m[未知参数: $1]\033[0m"
            echo "Usage: ./install.sh [--role master|node] [--php on|off] [--fresh] [--init-local-mysql] [--mysql-user USER] [--init-local-redis] [--redis-port PORT] [--redis-password PASSWORD] [--redis-db DB]"
            exit 1
            ;;
    esac
done

if [ "$ROLE" != "master" ] && [ "$ROLE" != "node" ]; then
    echo -e "\033[31m[role 只能是 master 或 node]\033[0m"
    exit 1
fi

if [ "$PHP_SUPPORT" != "on" ] && [ "$PHP_SUPPORT" != "off" ]; then
    echo -e "\033[31m[php 只能是 on 或 off]\033[0m"
    exit 1
fi

if [ -z "$MYSQL_USER" ]; then
    echo -e "\033[31m[mysql-user 不能为空]\033[0m"
    exit 1
fi

if [ -z "$REDIS_PORT" ] || [ -z "$REDIS_PASSWORD" ] || [ -z "$REDIS_DB" ]; then
    echo -e "\033[31m[redis-port、redis-password 和 redis-db 不能为空]\033[0m"
    exit 1
fi

if ! [[ "$REDIS_DB" =~ ^[0-9]+$ ]]; then
    echo -e "\033[31m[redis-db 必须是非负整数]\033[0m"
    exit 1
fi

echo -e "\033[34m[部署角色: $ROLE]\033[0m"
echo -e "\033[34m[PHP-FPM 支持: $PHP_SUPPORT]\033[0m"
echo -e "\033[34m[清理模式: $FRESH_INSTALL]\033[0m"

if [ "$(id -u)" -ne 0 ]; then
    echo -e "\033[31m[请使用 root 用户执行 install.sh]\033[0m"
    exit 1
fi

if [ "$ROLE" = node ] && [ "$OPENRESTY_WORKER_ENABLED" = on ]; then
    OPENRESTY_WORKER_CONFIG=$(readlink -m -- "$OPENRESTY_WORKER_CONFIG")
    if [ -e "$OPENRESTY_WORKER_CONFIG" ] || [ "$OPENRESTY_WORKER_CONFIG" != /etc/zhongkui-openresty/node.conf ]; then
        bash "$SCRIPT_DIR/scripts/upgrade/enable_openresty_worker.sh" --check-config "$OPENRESTY_WORKER_CONFIG"
    fi
fi

OPENRESTY_PATH=/opt/openresty
OPENRESTY_VERSION=1.31.9.1
OPENRESTY_ARCHIVE="openresty-$OPENRESTY_VERSION.tar.gz"
OPENRESTY_SHA256=71d49935bdc186dafc1f4b0a8ba44dba1bf4abc8ca52d4621f2039ec8fdcc95f
OPENRESTY_RELEASE="/opt/openresty-releases/$OPENRESTY_VERSION"
OPENRESTY_CURRENT=/opt/openresty-current
NGINX_PREFIX="$OPENRESTY_PATH/nginx/"
NGINX_CONF="${NGINX_PREFIX}conf/nginx.conf"
PRIVATE_OPENSSL=""
if [ -f /etc/redhat-release ] && grep -Eq 'release 7([.]|[[:space:]]|$)' /etc/redhat-release; then
    PRIVATE_OPENSSL=/opt/openresty-deps/openssl-3.5.9
fi
if systemctl is-active --quiet openresty || [ -e "$OPENRESTY_CURRENT" ] || [ -L "$OPENRESTY_CURRENT" ] || [ -e "$OPENRESTY_RELEASE" ] || [ -L "$OPENRESTY_RELEASE" ]; then
    echo "Existing OpenResty service or versioned runtime detected. Use the separate upgrade procedure." >&2
    exit 1
fi

if [ "$WAF_REQUEST_HOOKS" = off ] && [ "$FRESH_INSTALL" != on ] &&
    { [ -f "$NGINX_CONF" ] || [ -f "${NGINX_PREFIX}conf/nginx.cnf" ]; }; then
    echo "--no-waf only applies to a new Nginx configuration. Existing configuration was not changed." >&2
    exit 1
fi

if [ -n "$LISTEN_PORT" ]; then
    if ! [[ "$LISTEN_PORT" =~ ^[1-9][0-9]{0,4}$ ]] || [ "$LISTEN_PORT" -gt 65535 ]; then
        echo "Invalid --listen-port: $LISTEN_PORT" >&2
        exit 1
    fi
    if [ "$FRESH_INSTALL" != on ] && { [ -f "$NGINX_CONF" ] || [ -f "${NGINX_PREFIX}conf/nginx.cnf" ]; }; then
        echo "--listen-port only applies to a new Nginx configuration." >&2
        exit 1
    fi
fi
if [ "$FRESH_INSTALL" = on ] || { [ ! -f "$NGINX_CONF" ] && [ ! -f "${NGINX_PREFIX}conf/nginx.cnf" ]; }; then
    if ss -lnt "sport = :${LISTEN_PORT:-80}" | awk 'NR > 1 && NF {found=1} END {exit !found}'; then
        echo "Port ${LISTEN_PORT:-80} is already in use. Choose a free --listen-port." >&2
        exit 1
    fi
fi

echo -e "\033[34m[检查基础依赖]\033[0m"
if command -v apt-get >/dev/null 2>&1; then
    apt-get update
    apt-get install -y build-essential wget unzip tar ca-certificates openssl libssl-dev libpcre3-dev zlib1g-dev pkg-config sudo cron
elif command -v yum >/dev/null 2>&1; then
    deps=(gcc gcc-c++ make wget unzip tar ca-certificates openssl openssl-devel pcre-devel zlib-devel pkgconfig sudo cronie)
    rpm -q "${deps[@]}" >/dev/null || yum install -y "${deps[@]}"
else
    echo -e "\033[31m[未识别包管理器，请先安装 gcc/make/wget/unzip/tar/openssl-devel/pcre-devel/zlib-devel/pkg-config/sudo]\033[0m"
    exit 1
fi

# Build the bundled EL7 dependency without replacing system Perl or OpenSSL.
if [ -n "$PRIVATE_OPENSSL" ] && { [ ! -r "$PRIVATE_OPENSSL/include/openssl/ssl.h" ] ||
    [ ! -r "$PRIVATE_OPENSSL/lib/libssl.so" ] || [ ! -r "$PRIVATE_OPENSSL/lib/libcrypto.so" ]; }; then
    if [ -e "$PRIVATE_OPENSSL" ] || [ -L "$PRIVATE_OPENSSL" ]; then
        echo "Incomplete OpenSSL installation at $PRIVATE_OPENSSL; move it aside before retrying." >&2
        exit 1
    fi
    (
        cd "$SCRIPT_DIR/waf"
        if [ ! -f el7-sources.sha256 ]; then
            echo "Missing waf/el7-sources.sha256; use the complete release package." >&2
            exit 1
        fi
        sha256sum -c el7-sources.sha256
        dep_dir=$(mktemp -d /opt/openresty-el7-build.XXXXXX)
        trap 'rm -rf -- "$dep_dir"' EXIT
        perl_bin=/opt/openresty-deps/perl-5.40.2/bin/perl
        if ! "$perl_bin" -MIPC::Cmd -e 1 2>/dev/null; then
            if [ -e /opt/openresty-deps/perl-5.40.2 ] || [ -L /opt/openresty-deps/perl-5.40.2 ]; then
                echo "Incomplete private Perl installation; move /opt/openresty-deps/perl-5.40.2 aside before retrying." >&2
                exit 1
            fi
            tar --no-same-owner -xzf perl5-5.40.2.tar.gz -C "$dep_dir"
            cd "$dep_dir/perl5-5.40.2"
            sh Configure -des -Dprefix=/opt/openresty-deps/perl-5.40.2
            make -j2
            make install
        fi
        "$perl_bin" -MIPC::Cmd -e 1
        tar --no-same-owner -xzf "$SCRIPT_DIR/waf/openssl-3.5.9.tar.gz" -C "$dep_dir"
        cd "$dep_dir/openssl-3.5.9"
        "$perl_bin" ./Configure linux-x86_64 --prefix="$PRIVATE_OPENSSL" \
            --openssldir="$PRIVATE_OPENSSL/ssl" --libdir=lib shared no-tests
        make -j2
        make DESTDIR="$dep_dir/stage" install_sw
        nm -D --defined-only "$dep_dir/stage$PRIVATE_OPENSSL/lib/libssl.so.3" | grep -w SSL_CTX_set_options
        mkdir -p /opt/openresty-deps
        mv -nT "$dep_dir/stage$PRIVATE_OPENSSL" "$PRIVATE_OPENSSL"
    )
fi

# 创建 webuser 用户
if ! id -u webuser >/dev/null 2>&1; then
    echo -e "\033[34m[创建 webuser 用户]\033[0m"
    useradd -m -s /bin/bash webuser
else
    echo -e "\033[34m[webuser 用户已存在]\033[0m"
fi

ZHONGKUI_PATH=$OPENRESTY_PATH/zhongkui-waf
GEOIP_DATABASE_PATH=/opt/openresty/share/GeoIP
PRESERVED_NGINX_CONF=""
PRESERVED_NGINX_SOURCE=""
FRESH_BACKUP_PATH=""

if [ "$FRESH_INSTALL" = "on" ] && [ -d "$OPENRESTY_PATH" ]; then
    FRESH_BACKUP_PATH="${OPENRESTY_PATH}.fresh.bak.$(date +%Y%m%d%H%M%S)"
    echo -e "\033[33m[--fresh 已启用：将清理 $OPENRESTY_PATH，备份到 $FRESH_BACKUP_PATH]\033[0m"
    mv "$OPENRESTY_PATH" "$FRESH_BACKUP_PATH"
fi

# 已部署 OpenResty 的服务器：优先保留现网 nginx 主配置，避免安装模板覆盖。
if [ "$FRESH_INSTALL" != "on" ] && [ -f "$OPENRESTY_PATH/nginx/conf/nginx.conf" ]; then
    PRESERVED_NGINX_SOURCE="$OPENRESTY_PATH/nginx/conf/nginx.conf"
elif [ "$FRESH_INSTALL" != "on" ] && [ -f "$OPENRESTY_PATH/nginx/conf/nginx.cnf" ]; then
    PRESERVED_NGINX_SOURCE="$OPENRESTY_PATH/nginx/conf/nginx.cnf"
fi

if [ -n "$PRESERVED_NGINX_SOURCE" ]; then
    PRESERVED_NGINX_CONF="/tmp/nginx_conf_preserved_$(date +%Y%m%d%H%M%S).conf"
    cp -f "$PRESERVED_NGINX_SOURCE" "$PRESERVED_NGINX_CONF"
    echo -e "\033[34m[已备份现网 nginx 主配置: $PRESERVED_NGINX_SOURCE -> $PRESERVED_NGINX_CONF]\033[0m"
fi

mkdir -p "$SRC_DIR"
if [ -d "$SCRIPT_DIR/waf" ]; then
    echo -e "\033[34m[同步 waf 目录离线安装包到 $SRC_DIR]\033[0m"
    for pkg in \
        "$OPENRESTY_ARCHIVE" \
        libmaxminddb-1.7.1.tar.gz \
        libinjection-master.zip \
        luaossl-rel-20220711.tar.gz \
        luafilesystem-master.zip \
        redis16381.zip \
        GeoLite2-City.mmdb
    do
        if [ -f "$SCRIPT_DIR/waf/$pkg" ] && [ ! -f "$SRC_DIR/$pkg" ]; then
            cp "$SCRIPT_DIR/waf/$pkg" "$SRC_DIR/$pkg"
            echo -e "\033[34m[已复制 $pkg]\033[0m"
        fi
    done
fi

cd "$SRC_DIR"
if [ ! -f "$OPENRESTY_ARCHIVE" ]; then
    wget "https://openresty.org/download/$OPENRESTY_ARCHIVE"
fi
printf '%s  %s\n' "$OPENRESTY_SHA256" "$OPENRESTY_ARCHIVE" | sha256sum -c -
build_dir=$(mktemp -d "$SRC_DIR/openresty-build.XXXXXX")
trap 'rm -rf -- "$build_dir"' EXIT
tar -xzf "$OPENRESTY_ARCHIVE" -C "$build_dir"
cd "$build_dir/openresty-$OPENRESTY_VERSION"

OPENRESTY_CONFIGURE_ARGS=(
    "--prefix=$OPENRESTY_RELEASE"
    "--user=webuser"
    "--group=users"
    "--with-http_ssl_module"
    "--with-http_v2_module"
    "--with-http_realip_module"
    "--with-http_sub_module"
    "--with-http_stub_status_module"
    "--with-http_auth_request_module"
    "--with-http_secure_link_module"
    "--with-stream"
    "--with-stream_ssl_module"
    "--with-stream_realip_module"
    "--with-stream_ssl_preread_module"
    "--without-pcre2"
    "--without-mail_pop3_module"
    "--without-mail_imap_module"
    "--without-mail_smtp_module"
)

if [ "$PHP_SUPPORT" = "off" ]; then
    OPENRESTY_CONFIGURE_ARGS+=("--without-http_fastcgi_module")
fi

if [ -n "$PRIVATE_OPENSSL" ]; then
    OPENRESTY_CONFIGURE_ARGS+=("--with-cc-opt=-I$PRIVATE_OPENSSL/include"
        "--with-ld-opt=-L$PRIVATE_OPENSSL/lib -Wl,-rpath,$PRIVATE_OPENSSL/lib"
        "--with-luajit-xcflags=-I$PRIVATE_OPENSSL/include"
        "--with-luajit-ldflags=-L$PRIVATE_OPENSSL/lib -Wl,-rpath,$PRIVATE_OPENSSL/lib")
fi

(
    if [ -n "$PRIVATE_OPENSSL" ]; then
        # Don't inherit flags from a shell configured for the system OpenSSL.
        unset CPPFLAGS CFLAGS CXXFLAGS LDFLAGS LIBS XCFLAGS C_INCLUDE_PATH CPATH \
            LIBRARY_PATH LD_LIBRARY_PATH PKG_CONFIG_PATH PKG_CONFIG_LIBDIR \
            MAKEFLAGS MFLAGS MAKEOVERRIDES LUAJIT_LIB LUAJIT_INC
        export PKG_CONFIG_LIBDIR="$PRIVATE_OPENSSL/lib/pkgconfig"
    fi
    ./configure "${OPENRESTY_CONFIGURE_ARGS[@]}"
    if [ -n "$PRIVATE_OPENSSL" ]; then
        jit_lib="build/luajit-root$OPENRESTY_RELEASE/luajit/lib/libluajit-5.1.so"
        jit_dynamic=$(readelf -d "$jit_lib")
        if grep -Eq 'NEEDED.*lib(ssl|crypto)\.so\.(1|10)(\.|\])' <<< "$jit_dynamic"; then
            echo "LuaJIT is linked to an old OpenSSL; refusing to build a mixed runtime." >&2
            exit 1
        fi
    fi
    make
    make install
)
if [ "$PHP_SUPPORT" = "on" ] && "$OPENRESTY_RELEASE/nginx/sbin/nginx" -V 2>&1 | grep -q -- '--without-http_fastcgi_module'; then
    echo -e "\033[31m[openresty 编译缺少 http_fastcgi_module，生产 PHP-FPM 场景无法使用 fastcgi_pass]\033[0m"
    exit 1
fi
if [ "$PHP_SUPPORT" = "on" ]; then
    echo -e "\033[34m[openresty 已启用 PHP-FPM/FastCGI 支持]\033[0m"
else
    echo -e "\033[34m[openresty 已按 --php off 禁用 http_fastcgi_module]\033[0m"
fi
echo -e "\033[34m[openresty安装成功]\033[0m"

install -d -m 755 "$NGINX_PREFIX"{conf,html,sbin}
# Keep deployed configuration and document roots; seed only missing defaults.
cp -an "$OPENRESTY_RELEASE/nginx/conf/." "${NGINX_PREFIX}conf/"
cp -an "$OPENRESTY_RELEASE/nginx/html/." "${NGINX_PREFIX}html/"

cd "$SRC_DIR"
if [ -d "$SCRIPT_DIR/conf" ] && [ -f "$SCRIPT_DIR/init.lua" ]; then
    echo -e "\033[34m[使用当前目录代码安装 ZhongKui-WAF]\033[0m"
    if [ -d "$ZHONGKUI_PATH" ] && [ "$(cd "$SCRIPT_DIR" && pwd)" != "$ZHONGKUI_PATH" ]; then
        BACKUP_PATH="${ZHONGKUI_PATH}.bak.$(date +%Y%m%d%H%M%S)"
        mv "$ZHONGKUI_PATH" "$BACKUP_PATH"
        echo -e "\033[34m[已备份旧目录到 $BACKUP_PATH]\033[0m"
    fi
    mkdir -p "$OPENRESTY_PATH"
    if [ "$(cd "$SCRIPT_DIR" && pwd)" != "$ZHONGKUI_PATH" ]; then
        cp -a "$SCRIPT_DIR" "$ZHONGKUI_PATH"
    fi
else
    if [ ! -f "zhongkui-waf-master.zip" ]; then
        echo -e "\033[34m[未发现 zhongkui-waf-master.zip 文件，开始下载]\033[0m"
        wget -O "$SRC_DIR/zhongkui-waf-master.zip" https://github.com/bukaleyang/zhongkui-waf/archive/refs/heads/master.zip --no-check-certificate
    else
        echo -e "\033[34m[发现 zhongkui-waf-master.zip 文件，跳过下载]\033[0m"
    fi
    rm -rf zhongkui-waf-master
    unzip -q zhongkui-waf-master.zip
    if [ -d "$ZHONGKUI_PATH" ]; then
        BACKUP_PATH="${ZHONGKUI_PATH}.bak.$(date +%Y%m%d%H%M%S)"
        mv "$ZHONGKUI_PATH" "$BACKUP_PATH"
        echo -e "\033[34m[已备份旧目录到 $BACKUP_PATH]\033[0m"
    fi
    mv ./zhongkui-waf-master $ZHONGKUI_PATH
fi

SYSTEM_TEMPLATE="$ZHONGKUI_PATH/conf/system-$ROLE.json"
if [ -f "$SYSTEM_TEMPLATE" ]; then
    cp "$SYSTEM_TEMPLATE" "$ZHONGKUI_PATH/conf/system.json"
    echo -e "\033[34m[已应用 $ROLE 节点配置模板]\033[0m"
else
    echo -e "\033[31m[未找到配置模板: $SYSTEM_TEMPLATE]\033[0m"
    exit 1
fi

mkdir -p $OPENRESTY_PATH/nginx/logs/hack
echo -e "\033[34m[hack目录已创建]\033[0m"
echo -e "\033[34m[zhongkui-waf安装成功]\033[0m"

cd "$SRC_DIR"
if [ ! -f "libmaxminddb-1.7.1.tar.gz" ]; then
    echo -e "\033[34m[未发现 libmaxminddb-1.7.1.tar.gz 文件，开始下载]\033[0m"
    wget https://github.com/maxmind/libmaxminddb/releases/download/1.7.1/libmaxminddb-1.7.1.tar.gz
else
    echo -e "\033[34m[发现 libmaxminddb-1.7.1.tar.gz 文件，跳过下载]\033[0m"
fi
rm -rf libmaxminddb-1.7.1
tar -zxf libmaxminddb-1.7.1.tar.gz
cd ./libmaxminddb-1.7.1
./configure
make && make install
echo /usr/local/lib >> /etc/ld.so.conf.d/local.conf
ldconfig
echo -e "\033[34m[libmaxminddb安装成功]\033[0m"


cd "$SRC_DIR"
if [ ! -f "libinjection-master.zip" ]; then
    echo -e "\033[34m[未发现 libinjection-master.zip 文件，开始下载]\033[0m"
    wget -O "$SRC_DIR/libinjection-master.zip" https://github.com/client9/libinjection/archive/refs/heads/master.zip
else
    echo -e "\033[34m[发现 libinjection-master.zip 文件，跳过下载]\033[0m"
fi
rm -rf libinjection-master
unzip -q libinjection-master.zip
cd ./libinjection-master

# libinjection 上游构建链包含 Python2 脚本。
# 新系统默认 python=python3 时会在生成 fingerprints 阶段报语法错。
# 这里优先使用压缩包内已生成的数据文件，避免触发 Python2 生成流程。
if [ -f "./src/Makefile" ] && [ -f "./src/fingerprints.txt" ] && [ -f "./src/sqlparse_data.json" ] && [ -f "./src/libinjection_sqli_data.h" ]; then
    sed -i 's/^sqlparse_data.json: sqlparse_map.py fingerprints$/sqlparse_data.json: sqlparse_map.py fingerprints.txt/' ./src/Makefile
    touch ./src/fingerprints.txt ./src/sqlparse_data.json ./src/libinjection_sqli_data.h
fi

make all
install -m 0644 ./src/libinjection.so "$OPENRESTY_RELEASE/lualib/libinjection.so"
echo -e "\033[34m[libinjection安装成功]\033[0m"


cd "$SRC_DIR"
if [ ! -f "luaossl-rel-20220711.tar.gz" ]; then
    echo -e "\033[34m[未发现 luaossl-rel-20220711.tar.gz 文件，开始下载]\033[0m"
    wget -O "$SRC_DIR/luaossl-rel-20220711.tar.gz" https://github.com/wahern/luaossl/archive/refs/tags/rel-20220711.tar.gz
else
    echo -e "\033[34m[发现 luaossl-rel-20220711.tar.gz 文件，跳过下载]\033[0m"
fi
rm -rf luaossl-rel-20220711
tar -zxf luaossl-rel-20220711.tar.gz
cd ./luaossl-rel-20220711

# 使用 pkg-config 获取 OpenSSL 编译参数
if [ -n "$PRIVATE_OPENSSL" ]; then
    OPENSSL_CFLAGS="-I$PRIVATE_OPENSSL/include"
    OPENSSL_LDFLAGS="-L$PRIVATE_OPENSSL/lib -Wl,-rpath,$PRIVATE_OPENSSL/lib -lssl -lcrypto"
elif command -v pkg-config >/dev/null 2>&1; then
    OPENSSL_CFLAGS=$(pkg-config --cflags openssl 2>/dev/null || pkg-config --cflags libssl 2>/dev/null || echo "-I/usr/include/openssl")
    OPENSSL_LDFLAGS=$(pkg-config --libs openssl 2>/dev/null || pkg-config --libs libssl 2>/dev/null || echo "-lssl -lcrypto")
else
    OPENSSL_CFLAGS="-I/usr/include/openssl"
    OPENSSL_LDFLAGS="-lssl -lcrypto"
fi

# 编译 luaossl，指定 OpenSSL 和 LuaJIT 路径
make all5.1 \
    includedir="$OPENRESTY_RELEASE/luajit/include/luajit-2.1" \
    CC="gcc" \
    CFLAGS="$OPENSSL_CFLAGS" \
    LDFLAGS="$OPENSSL_LDFLAGS" && \
make install5.1 \
    lua51cpath="$OPENRESTY_RELEASE/lualib" \
    lua51path="$OPENRESTY_RELEASE/lualib"

if [ ! -f "$OPENRESTY_RELEASE/lualib/_openssl.so" ] || [ ! -f "$OPENRESTY_RELEASE/lualib/openssl.lua" ]; then
    echo -e "\033[31m[luaossl安装失败，未找到 _openssl.so 或 openssl.lua]\033[0m"
    exit 1
fi
echo -e "\033[34m[luaossl安装成功]\033[0m"


cd "$SRC_DIR"
if [ ! -f "luafilesystem-master.zip" ]; then
    echo -e "\033[34m[未发现 luafilesystem-master.zip 文件，开始下载]\033[0m"
    wget -O "$SRC_DIR/luafilesystem-master.zip" https://github.com/lunarmodules/luafilesystem/archive/refs/heads/master.zip
else
    echo -e "\033[34m[发现 luafilesystem-master.zip 文件，跳过下载]\033[0m"
fi
rm -rf luafilesystem-master
unzip -q luafilesystem-master.zip
cd ./luafilesystem-master
make INCS="-I$OPENRESTY_RELEASE/luajit/include/luajit-2.1"
install -m 0644 ./src/lfs.so "$OPENRESTY_RELEASE/lualib/lfs.so"
echo -e "\033[34m[luafilesystem安装成功]\033[0m"


# =================maxminddb数据库文件自动更新start=================

mkdir -p $GEOIP_DATABASE_PATH

# 检查是否存在 GeoLite2-City.mmdb 文件
if [ -f "$SRC_DIR/GeoLite2-City.mmdb" ]; then
    echo -e "\033[34m[发现 GeoLite2-City.mmdb 文件，直接复制]\033[0m"
    cp "$SRC_DIR/GeoLite2-City.mmdb" $GEOIP_DATABASE_PATH/
else
    echo -e "\033[34m[未发现 GeoLite2-City.mmdb 文件，安装 geoipupdate]\033[0m"
    cd "$SRC_DIR"
    if [ ! -f "geoipupdate_6.0.0_linux_386.tar.gz" ]; then
        wget https://github.com/maxmind/geoipupdate/releases/download/v6.0.0/geoipupdate_6.0.0_linux_386.tar.gz
    fi
    rm -rf geoipupdate_6.0.0_linux_386
    tar -zxf geoipupdate_6.0.0_linux_386.tar.gz
    mv ./geoipupdate_6.0.0_linux_386/geoipupdate /usr/local/bin/geoipupdate


    if [ -x "/usr/local/bin/geoipupdate" ]; then
        # 将配置文件GeoIP.conf写入到/usr/local/etc/目录
    echo "
AccountID your AccountID
LicenseKey your LicenseKey
#EditionIDs GeoLite2-ASN GeoLite2-City GeoLite2-Country
EditionIDs GeoLite2-City
DatabaseDirectory $GEOIP_DATABASE_PATH
" >> /usr/local/etc/GeoIP.conf

        echo -e "\033[34m[GeoIP.conf安装成功]\033[0m"

        echo "32 8 * * 1,3 /usr/local/bin/geoipupdate" | crontab -
        echo -e "\033[34m[geoipupdate安装成功]\033[0m"

        mkdir -p $GEOIP_DATABASE_PATH
        /usr/local/bin/geoipupdate
    fi
fi
# =================maxminddb数据库文件自动更新end=================

# =================文件夹权限设置start=================

echo -e "\033[34m[设置文件夹权限]\033[0m"

# 设置 zhongkui-waf 目录权限，确保 webuser 用户有读写权限
chown -R webuser:users $OPENRESTY_PATH/zhongkui-waf
chmod -R 755 $OPENRESTY_PATH/zhongkui-waf
chmod 600 "$ZHONGKUI_PATH/conf/system.json" "$SYSTEM_TEMPLATE"
mkdir -p /opt/openresty/zhongkui-program-releases
chown -R webuser:users /opt/openresty/zhongkui-program-releases
mkdir -p /opt/openresty/zhongkui-geoip-releases
chown -R webuser:users /opt/openresty/zhongkui-geoip-releases

if [ "$ROLE" = "node" ]; then
    cp -f "$ZHONGKUI_PATH/deploy/systemd/zhongkui-node-updater.service" /etc/systemd/system/
    cp -f "$ZHONGKUI_PATH/deploy/systemd/zhongkui-node-updater.timer" /etc/systemd/system/
    chmod 755 "$ZHONGKUI_PATH/bin/node_updater.sh"
    chmod 755 "$ZHONGKUI_PATH/bin/geoip_updater.sh"
    systemctl daemon-reload
    systemctl enable --now zhongkui-node-updater.timer
fi

# 设置日志目录权限
mkdir -p $OPENRESTY_PATH/nginx/logs/hack
chown -R webuser:users $OPENRESTY_PATH/nginx/logs
chmod -R 755 $OPENRESTY_PATH/nginx/logs

# 设置 GeoIP 数据库目录权限
chown -R webuser:users $GEOIP_DATABASE_PATH
chmod -R 755 $GEOIP_DATABASE_PATH

echo -e "\033[34m[文件夹权限设置完成]\033[0m"

# =================文件夹权限设置end=================

# =================OpenResty nginx.conf 配置start=================

echo -e "\033[34m[生成 OpenResty nginx.conf]\033[0m"

ADMIN_INCLUDE=""
if [ "$ROLE" = "master" ]; then
    ADMIN_INCLUDE="    include $ZHONGKUI_PATH/admin/conf/admin.conf;"
fi
WAF_INCLUDE="$ZHONGKUI_PATH/admin/conf/waf.conf"
if [ "$WAF_REQUEST_HOOKS" = off ]; then
    WAF_INCLUDE="$ZHONGKUI_PATH/openresty-waf/waf-init.conf"
    echo "[WAF request hooks disabled; cluster and admin initialization retained]"
fi

NGINX_TEMPLATE="$ZHONGKUI_PATH/waf/nginx.conf.default"
if [ ! -f "$NGINX_TEMPLATE" ]; then
    echo -e "\033[31m[未找到 nginx.conf 模板: $NGINX_TEMPLATE]\033[0m"
    exit 1
fi

sed \
    -e "s/^\([[:space:]]*listen[[:space:]]\+\)80;/\1${LISTEN_PORT:-80};/" \
    -e "s#__ZHONGKUI_PATH__#$ZHONGKUI_PATH#g" \
    -e "s#__WAF_INCLUDE__#$WAF_INCLUDE#g" \
    -e "s#__ADMIN_INCLUDE__#$ADMIN_INCLUDE#g" \
    "$NGINX_TEMPLATE" > "$OPENRESTY_PATH/nginx/conf/nginx.conf"

echo -e "\033[34m[nginx.conf 已生成，当前角色: $ROLE]\033[0m"

# 已有部署场景：恢复安装前备份的主配置，防止覆盖现网 nginx.conf。
if [ -n "$PRESERVED_NGINX_CONF" ] && [ -f "$PRESERVED_NGINX_CONF" ]; then
    cp -f "$PRESERVED_NGINX_CONF" "$OPENRESTY_PATH/nginx/conf/nginx.conf"
    echo -e "\033[34m[已恢复现网 nginx 主配置到 $OPENRESTY_PATH/nginx/conf/nginx.conf]\033[0m"
fi

# =================OpenResty nginx.conf 配置end=================

# =================Redis 配置start=================

if [ "$INIT_LOCAL_REDIS" = "on" ]; then
    echo -e "\033[34m[安装本机 Redis]\033[0m"

    if [ ! -f "$SRC_DIR/redis16381.zip" ]; then
        echo -e "\033[31m[未找到 Redis 离线包: $SRC_DIR/redis16381.zip]\033[0m"
        exit 1
    fi

    REDIS_PATH="$OPENRESTY_PATH/redis16381"
    rm -rf "$REDIS_PATH"
    unzip -q "$SRC_DIR/redis16381.zip" -d "$OPENRESTY_PATH"
    chmod +x "$REDIS_PATH"/redis-*
    rm -f "$REDIS_PATH/redis.pid"

    sed -i \
        -e 's/^bind .*/bind 0.0.0.0/' \
        -e 's/^port .*/port '"$REDIS_PORT"'/' \
        -e 's/^requirepass .*/requirepass "'"$REDIS_PASSWORD"'"/' \
        -e 's/^pidfile .*/pidfile "redis.pid"/' \
        -e 's|^logfile .*|logfile "./redis.log"|' \
        -e 's|^dir .*|dir ./|' \
        "$REDIS_PATH/redis.conf"

    cat > /usr/lib/systemd/system/redis16381.service <<EOF
[Unit]
Description=ZhongKui Redis
After=network.target

[Service]
Type=forking
WorkingDirectory=$REDIS_PATH
PIDFile=$REDIS_PATH/redis.pid
ExecStart=$REDIS_PATH/redis-server $REDIS_PATH/redis.conf
ExecStop=$REDIS_PATH/redis-cli -h 127.0.0.1 -p $REDIS_PORT -a '$REDIS_PASSWORD' shutdown
Restart=on-failure
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable redis16381
    systemctl restart redis16381

    sed -i '/"redis"[[:space:]]*:/,/"rulesSort"[[:space:]]*:/ {
        s/"host": *"[^"]*"/"host": "127.0.0.1"/
        s/"password": *"[^"]*"/"password": "'"$REDIS_PASSWORD"'"/
        s/"port": *[0-9][0-9]*/"port": '"$REDIS_PORT"'/
        s/"db": *[0-9][0-9]*/"db": '"$REDIS_DB"'/
    }' "$ZHONGKUI_PATH/conf/system.json"

    echo -e "\033[34m[Redis 安装完成: 127.0.0.1:$REDIS_PORT db=$REDIS_DB]\033[0m"
else
    echo -e "\033[34m[跳过本机 Redis 安装；请确认 conf/system.json 中的 Redis 配置可用]\033[0m"
fi

# =================Redis 配置end=================

# =================MySQL 数据库配置start=================

if [ "$ROLE" = "master" ] && [ "$INIT_LOCAL_MYSQL" = "on" ]; then
    echo -e "\033[34m[配置 MySQL 数据库]\033[0m"

    # 检查 MySQL 是否已安装
    if ! command -v mysql >/dev/null 2>&1; then
        echo -e "\033[34m[未发现 MySQL，开始安装]\033[0m"
    
        if command -v apt-get >/dev/null 2>&1; then
            # Ubuntu/Debian
            apt-get update && apt-get install -y mysql-server
        elif command -v yum >/dev/null 2>&1; then
            # CentOS/RHEL
            yum install -y mysql-server
            systemctl start mysqld
            systemctl enable mysqld
        fi
    fi

    # 等待 MySQL 启动
    sleep 5

    # 创建 MySQL 用户和数据库
    MYSQL_PASSWORD="CHANGE_ME"
    MYSQL_DATABASE="zhongkui_waf"

    # 执行 MySQL 命令
    echo -e "\033[34m[创建 MySQL 用户和数据库]\033[0m"
    mysql -u root -e "CREATE USER IF NOT EXISTS '${MYSQL_USER}'@'127.0.0.1' IDENTIFIED WITH mysql_native_password BY '${MYSQL_PASSWORD}';"
    mysql -u root -e "CREATE DATABASE IF NOT EXISTS ${MYSQL_DATABASE};"
    mysql -u root -e "GRANT ALL PRIVILEGES ON ${MYSQL_DATABASE}.* TO '${MYSQL_USER}'@'127.0.0.1';"
    mysql -u root -e "FLUSH PRIVILEGES;"
    sed -i '/"mysql"[[:space:]]*:/,/"redis"[[:space:]]*:/ {
        s/"host": *"[^"]*"/"host": "127.0.0.1"/
        s/"port": *"[^"]*"/"port": "3306"/
        s/"user": *"[^"]*"/"user": "'"$MYSQL_USER"'"/
    }' "$ZHONGKUI_PATH/conf/system.json"

    echo -e "\033[34m[MySQL 数据库配置完成]\033[0m"
else
    echo -e "\033[34m[跳过本机 MySQL 安装与初始化；请确认 conf/system.json 中的 MySQL 配置可用]\033[0m"
fi

# =================MySQL 数据库配置end=================

# =================sudo 权限配置start=================

echo -e "\033[34m[配置 webuser sudo 权限]\033[0m"

# 创建 sudoers.d 目录（如果不存在）
mkdir -p /etc/sudoers.d

# 创建 webuser 的 sudo 权限配置文件
cat > /etc/sudoers.d/webuser <<EOF
# 允许 webuser 无密码执行 nginx 命令
webuser ALL=(root) NOPASSWD: /opt/openresty/nginx/sbin/nginx -s reload, /opt/openresty/nginx/sbin/nginx -t
EOF

# 设置文件权限
chmod 440 /etc/sudoers.d/webuser

echo -e "\033[34m[sudo 权限配置完成]\033[0m"

# =================sudo 权限配置end=================

# =================systemd服务配置start=================

"$OPENRESTY_RELEASE/nginx/sbin/nginx" -t -p "$NGINX_PREFIX" -c "$NGINX_CONF"
ln -sT "$OPENRESTY_RELEASE" "$OPENRESTY_CURRENT"

# Preserve the command paths used by existing WAF scripts and sudoers.
legacy_nginx="${NGINX_PREFIX}sbin/nginx"
if [ -f "$legacy_nginx" ]; then
    cp -a "$legacy_nginx" "$legacy_nginx.pre-versioned.$(date +%Y%m%d%H%M%S)"
fi
wrapper=$(mktemp "${NGINX_PREFIX}sbin/nginx-wrapper.XXXXXX")
cat > "$wrapper" <<'EOF'
#!/bin/sh
exec /opt/openresty-current/nginx/sbin/nginx -p /opt/openresty/nginx/ -c /opt/openresty/nginx/conf/nginx.conf "$@"
EOF
chmod 755 "$wrapper"
mv -fT "$wrapper" "$legacy_nginx"

cat > /usr/lib/systemd/system/openresty.service <<EOF
[Unit]
Description=OpenResty
After=network.target

[Service]
Type=forking
PIDFile=/opt/openresty/nginx/logs/nginx.pid
ExecStart=$OPENRESTY_CURRENT/nginx/sbin/nginx -p $NGINX_PREFIX -c $NGINX_CONF
ExecReload=$OPENRESTY_CURRENT/nginx/sbin/nginx -p $NGINX_PREFIX -c $NGINX_CONF -s reload
ExecStop=$OPENRESTY_CURRENT/nginx/sbin/nginx -p $NGINX_PREFIX -c $NGINX_CONF -s quit
User=root
Group=root
Restart=on-failure
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable openresty
systemctl start openresty

echo -e "\033[34m[openresty systemd服务配置成功]\033[0m"

# =================安装后校验start=================

echo -e "\033[34m[执行安装后校验]\033[0m"

fail_check() {
    echo -e "\033[31m[校验失败] $1\033[0m"
    exit 1
}

for required_file in \
    "$OPENRESTY_PATH/nginx/sbin/nginx" \
    "$OPENRESTY_PATH/nginx/conf/nginx.conf" \
    "$ZHONGKUI_PATH/conf/system.json" \
    "$OPENRESTY_RELEASE/lualib/libinjection.so" \
    "$OPENRESTY_RELEASE/lualib/lfs.so" \
    "$OPENRESTY_RELEASE/lualib/_openssl.so" \
    "$OPENRESTY_RELEASE/lualib/openssl.lua" \
    "$GEOIP_DATABASE_PATH/GeoLite2-City.mmdb"
do
    [ -f "$required_file" ] || fail_check "缺少文件: $required_file"
done

systemctl is-active --quiet openresty || fail_check "openresty 服务未运行"
nginx_pid=$(systemctl show -p MainPID openresty) || fail_check "无法读取 OpenResty MainPID"
nginx_pid=${nginx_pid#MainPID=}
[[ "$nginx_pid" =~ ^[1-9][0-9]*$ ]] || fail_check "OpenResty MainPID 无效"
[ "$(readlink -f "/proc/$nginx_pid/exe")" = "$OPENRESTY_RELEASE/nginx/sbin/nginx" ] || fail_check "unexpected OpenResty executable"
sudo -u webuser sudo -n -- "$legacy_nginx" -t >/dev/null 2>&1 || fail_check "nginx 配置检测失败"

grep -q "include $ZHONGKUI_PATH/admin/conf/sites.conf;" "$OPENRESTY_PATH/nginx/conf/nginx.conf" || fail_check "nginx.conf 未包含 sites.conf"
if [ "$ROLE" = "master" ]; then
    grep -q "include $ZHONGKUI_PATH/admin/conf/admin.conf;" "$OPENRESTY_PATH/nginx/conf/nginx.conf" || fail_check "master 模式未包含 admin.conf"
else
    if grep -q "include $ZHONGKUI_PATH/admin/conf/admin.conf;" "$OPENRESTY_PATH/nginx/conf/nginx.conf"; then
        fail_check "node 模式不应包含 admin.conf"
    fi
fi

if [ "$INIT_LOCAL_REDIS" = "on" ]; then
    systemctl is-active --quiet redis16381 || fail_check "redis16381 服务未运行"
    "$OPENRESTY_PATH/redis16381/redis-cli" -h 127.0.0.1 -p "$REDIS_PORT" -a "$REDIS_PASSWORD" PING | grep -q PONG || fail_check "本机 Redis PING 失败"
fi

if [ "$ROLE" = "master" ] && [ "$INIT_LOCAL_MYSQL" = "on" ]; then
    mysql -u root -e "USE zhongkui_waf; SELECT 1;" >/dev/null 2>&1 || fail_check "本机 MySQL 校验失败"
fi

echo -e "\033[34m[安装后校验通过]\033[0m"
if [ "$ROLE" = node ] && [ "$OPENRESTY_WORKER_ENABLED" = on ]; then
    if [ -f "$OPENRESTY_WORKER_CONFIG" ]; then
        bash "$SCRIPT_DIR/scripts/upgrade/enable_openresty_worker.sh" "$OPENRESTY_WORKER_CONFIG"
    else
        bash "$SCRIPT_DIR/scripts/upgrade/enable_openresty_worker.sh" \
            --from-system "$SCRIPT_DIR/conf/system-node.json" "${LISTEN_PORT:-80}"
    fi
fi
echo -e "\033[34m[部署完成，角色: $ROLE]\033[0m"

# =================安装后校验end=================

# =================systemd服务配置end=================
