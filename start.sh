#!/usr/bin/env bash
#
# PHP + MySQL 版聊天室启动脚本（开发用）。
#
# 用法：
#   ./start.sh               # 用默认配置启动
#   DB_PASS=xxx ./start.sh   # 指定 MySQL 密码
#
# 生产环境请改用 Apache/Nginx + PHP-FPM，把 public/ 作为文档根目录。

set -euo pipefail

cd "$(dirname "$0")"

# 默认监听端口。
PORT="${PORT:-3000}"
HOST="${HOST:-0.0.0.0}"

# MySQL 连接（默认开发账号 chatroom）。
export DB_DSN="${DB_DSN:-mysql:host=127.0.0.1;dbname=chatroom_php;charset=utf8mb4}"
export DB_USER="${DB_USER:-chatroom}"
if [ -z "${DB_PASS:-}" ]; then
  echo "提示：未设置 DB_PASS，将用空密码连接 MySQL。若报 Access denied 请 export DB_PASS=..." 1>&2
fi

exec php -S "${HOST}:${PORT}" -t public public/index.php
