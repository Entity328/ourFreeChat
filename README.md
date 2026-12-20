# 原生 HTML 在线聊天室 · PHP + MySQL 版

这是原 Node.js + SQLite 版聊天室的 **PHP + MySQL 重写版**。功能、API、页面结构与安全机制与原版保持一致，存储层改为 MySQL。

> 本仓库默认分支 `main` 是 **Node.js + SQLite 版**；本分支 `php-mysql` 是 **PHP + MySQL 版**。

- 原生 HTML + CSS + JavaScript，页面样式与原版相同
- 注册 / 登录 / 登出
- **每个 IP 每个自然月只能注册 1 个账号**（配额持久化在 MySQL，重启不重置）
- 文字消息 + 图片消息（每条消息最多一张图片）
- **管理员后台**：封禁账号 / 封禁 IP、禁言、清空聊天记录（销毁加密密钥）
- **聊天内容加密存储**：消息正文、图片、链接预览用 AES-256-GCM 加密后写入 MySQL，密钥独立于数据库
- 密码使用 **scrypt**（PHP sodium `sodium_crypto_pwhash_scryptsalsa208sha256`）加盐哈希，不保存明文
- 会话令牌只把 SHA-256 摘要存进数据库，通过 `HttpOnly`、`SameSite=Lax` Cookie 传递
- 登录后才能进入聊天室；消息通过 SSE（Server-Sent Events）实时推送
- MySQL 持久化用户、会话、图片和聊天消息

## 运行环境

- PHP **8.1+**（需要扩展：`pdo_mysql`、`openssl`、`sodium`、`mbstring`、`curl`）
- MySQL / MariaDB **10.5+**（需要 `utf8mb4` 与 InnoDB）

## 部署方式

### 1. 建库建表

使用 MySQL 根账号执行 `schema.sql`：

```bash
mariadb -u root -p < schema.sql
```

### 2. 建一个专用 MySQL 用户

```sql
CREATE USER IF NOT EXISTS 'chatroom'@'localhost' IDENTIFIED BY '换成你的强密码';
GRANT ALL PRIVILEGES ON chatroom_php.* TO 'chatroom'@'localhost';
FLUSH PRIVILEGES;
```

### 3. 启动（开发用 PHP 内置服务器）

```bash
cd /path/to/this/repo          # php-mysql 分支
export DB_PASS='换成你的强密码'   # 对应第 2 步的密码
php -S 0.0.0.0:3000 -t public public/index.php
```

默认访问 <http://localhost:3000>。也可以用 `./start.sh` 快捷启动。

### 4. 生产部署（Apache / Nginx + PHP-FPM）

把 `public/` 作为文档根目录，所有请求交给 `public/index.php`：

**Nginx 示例：**

```nginx
server {
    listen 443 ssl;
    server_name chat.example.com;
    root /var/www/ourfreenet-php/public;
    index index.php;

    # SSL 证书配置…

    location / {
        try_files $uri $uri/ /index.php$is_args$args;
    }

    location ~ \.php$ {
        include fastcgi_params;
        fastcgi_pass unix:/run/php/php8.3-fpm.sock;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        # 放行 SSE 长连接并关闭缓冲
        fastcgi_buffering off;
        proxy_read_timeout 1h;
    }

    # 给 PHP-FPM 传环境变量（在 php-fpm.conf 里设 env[DB_PASS]=...）
}
```

> 生产请务必：设 `COOKIE_SECURE=1`（HTTPS）、`TRUST_PROXY=1`（在可信反向代理后），并把监听/`HOST` 限为 `127.0.0.1`。PHP-FPM 需要多 worker（默认即有）。

### 5. 创建 / 提升管理员

通过环境变量引导，启动时自动生效：

```bash
# 创建新管理员（账号不存在时）
ADMIN_USERNAME=admin ADMIN_PASSWORD='替换成你的强密码' php -S 0.0.0.0:3000 -t public public/index.php

# 把已有账号提升为管理员（不修改密码）
ADMIN_USERNAME=Admin php -S ...

# 重置已有管理员的密码（旧会话会全部失效）
ADMIN_USERNAME=Admin ADMIN_PASSWORD='新密码' ADMIN_RESET_PASSWORD=1 php -S ...
```

## 配置

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `DB_DSN` | `mysql:host=127.0.0.1;dbname=chatroom_php;charset=utf8mb4` | MySQL DSN |
| `DB_USER` | `chatroom` | MySQL 用户名 |
| `DB_PASS` | 空 | MySQL 密码 |
| `COOKIE_SECURE` | 未开启 | 设为 `1` 时 Cookie 增加 `Secure`，仅 HTTPS 下可用 |
| `TRUST_PROXY` | 未开启 | 设为 `1` 时从 `CF-Connecting-IP` / `X-Forwarded-For` 读取客户端 IP，**仅在可信反向代理之后开启** |
| `REGISTER_PER_IP_PER_MONTH` | `1` | 每 IP 每自然月注册上限（1–100） |
| `CHAT_KEY_FILE` | 与项目同目录 `data/chat.key` | 内容加密密钥文件路径；建议放仓库之外 |
| `IP_HASH_SECRET` | 自动生成并存库 | 计算 IP 摘要的 HMAC 密钥（≥16 字符） |
| `ADMIN_USERNAME` | 未设置 | 管理员引导用户名 |
| `ADMIN_PASSWORD` | 未设置 | 创建/重置管理员密码（8–128 字符） |
| `ADMIN_RESET_PASSWORD` | 未开启 | 设为 `1` 时重置已存在管理员密码 |
| `VEILPROX_SERVER` | 未设置 | VeilProx 服务端地址 `host:port`；设置后启用链接预览 |
| `VEILPROX_KEY` | 未设置 | VeilProx 预共享密钥（hex） |
| `VEILPROX_SNI` | 未设置 | VeilProx TLS 伪装域名 |
| `VEILPROX_INSECURE` | 默认开启 | 设为 `0` 时校验 VeilProx 服务端证书 |

## 与原 Node 版的差异（因运行模型不同）

1. **SSE 实时推送**：PHP-FPM 长连接会占用 worker，因此 SSE 采用「历史快照 + 每 1.5 秒轮询数据库」的方式，前端 `EventSource` 使用方式不变。消息仍实时（最多 1.5s 延迟）推送到所有客户端。PHP 内置服务器是单线程的，SSE 连接期间无法同时处理其它请求（生产中请用多 worker 的 PHP-FPM）。

2. **内存限流按进程隔离**：注册/登录/消息的固定窗口限流器使用进程内数组。多 worker 下各进程独立计数（近似防护）。

3. **清空聊天记录的「重启」语义**：PHP 是无状态请求模型。清空时删除密钥文件并写 `chat_key_destroyed` 标记；该标记清除（即「重启」）前，新消息返回 `503`。要恢复发送：

   ```bash
   mariadb -e "DELETE FROM chatroom_php.app_settings WHERE setting_key='chat_key_destroyed'"
   ```

4. **VeilProx 客户端**：PHP 的 stream 栈无法在 TCP 与 TLS 之间插入自定义流混淆层，因此 VeilProx 客户端以标准 TLS 连接发送 v2 帧（不应用混淆层）。需服务端接受非混淆 TLS；未配置 `VEILPROX_SERVER`/`VEILPROX_KEY` 时链接预览自动禁用。

## 数据表（MySQL）

| 表 | 说明 |
| --- | --- |
| `users` | 用户名、归一化用户名、scrypt 密码哈希、创建时间、管理员/封禁/禁言标记 |
| `sessions` | 会话令牌的 SHA-256 摘要、用户 ID、过期时间（默认 7 天） |
| `images` | 随机 ID、上传者、MIME、尺寸、明文字节数、加密图片 BLOB、创建时间 |
| `messages` | 发送者 ID、发送时用户名、可选图片 ID、可选链接预览、时间戳、加密正文 |
| `registration_ips` | 注册配额的 IP 摘要、月份、用户 ID、注册时间 |
| `ip_bans` | 被封禁 IP 明文、HMAC 摘要、理由、操作人、时间 |
| `app_settings` | 应用内部配置（IP 摘要密钥、`chat_key_destroyed` 标记等） |

完整建表 SQL 见 [`schema.sql`](schema.sql)。时间统一为 Unix 毫秒时间戳（BIGINT）。

## 目录结构

```text
.
├── public/
│   ├── index.php        # 前端控制器 / 路由器（唯一入口）
│   ├── login.html
│   ├── register.html
│   ├── chat.html
│   ├── admin.html
│   ├── auth.js
│   ├── chat.js
│   ├── admin.js
│   └── style.css
├── src/
│   ├── bootstrap.php    # 引导：加载模块、初始化应用单例
│   ├── app.php          # 路由处理函数、会话、SSE、管理员接口、图片媒体
│   ├── db.php           # PDO MySQL 数据访问层
│   ├── auth.php         # scrypt 密码哈希、会话令牌
│   ├── content-crypto.php # AES-256-GCM 内容加密、密钥管理
│   ├── client-ip.php    # 客户端 IP 归一化、代理头、IP 摘要
│   ├── image.php        # 图片格式/尺寸校验、元数据清理
│   ├── link-preview.php # 链接预览：URL 提取、SSRF 防护、HTML 解析、预览器
│   ├── veilprox.php     # VeilProx 客户端（v2 帧协议）
│   ├── rate-limit.php   # 内存固定窗口限流
│   ├── registration.php # 自然月键、注册配额参数
│   ├── validation.php   # 输入校验
│   └── config.php       # 环境变量配置
├── schema.sql           # MySQL 建表脚本
├── start.sh             # 开发启动脚本
└── README.md
```

## 安全机制

- **SQL 注入**：全部使用 PDO 预处理语句与参数绑定。
- **存储型 XSS**：消息/用户名只用 `textContent` 写入 DOM，CSP 禁止内联脚本/样式并启用 Trusted Types；SVG 上传被拒绝，图片响应强制 `nosniff`。
- **CSRF**：会话 Cookie `SameSite=Lax`；所有写接口要求 JSON，检查 `Origin` 和 `Sec-Fetch-Site`。
- **路径穿越**：媒体 ID 用 128 位随机值 + 白名单正则，不拼用户可控文件名。
- **MIME 混淆 / 多态文件**：按文件头识别格式，要求声明类型与实际一致，裁掉尾随载荷，固定类型 + `nosniff` + 沙箱 CSP。
- **隐私元数据**：上传的 PNG/JPEG/GIF/WebP 自动剥离 EXIF/GPS/XMP/IPTC/注释，清理失败拒绝上传。
- **静态加密**：正文与图片 AES-256-GCM 加密入库，每条记录独立随机 IV，AAD 绑定记录身份；密钥文件权限 `0600`，独立存放，清空时销毁。
- **权限控制**：管理接口服务端校验 `is_admin`；管理员不能封禁/禁言自己或其他管理员；封禁账号立即删除其全部会话。
- **资源耗尽**：认证后才读取大请求体；消息接口限制约 6 MB 请求体、图片解码后 4 MB、尺寸与像素上限。
- **注册滥用与隐私**：每 IP 每自然月只能注册一个账号；IP 只以 HMAC 摘要形式保存；默认不信任任何转发头。
