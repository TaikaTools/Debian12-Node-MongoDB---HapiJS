#!/bin/bash

# This script installs:
# - Node.js 24.x LTS
# - MongoDB 8.0 (secure, auth enabled)
# - Nginx (reverse proxy + fast static/images, stream videos)
# - Hapi.js for REST API, auth, logic, and database
# - PM2 (process manager with clustering)
# - ufw (Uncomplicated Firewall)
# - Optional: tmux for session persistence
# - Creates a dedicated non-root system user for the app
# - Generates strong random secrets and SFTP password
# - Interactive SSL setup (Let's Encrypt real or test cert)
# - Optional self-signed cert for domain / IP access
# - Hardening security and performance tweaks

set -e

get_public_ip() {
    local ip
    ip=$(dig +short myip.opendns.com @resolver1.opendns.com 2>/dev/null)
    if [[ $ip =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        echo "$ip"
        return
    fi
    for url in "https://ipinfo.io/ip" "https://ifconfig.me" "https://api.ipify.org" "https://checkip.amazonaws.com"; do
        ip=$(curl -s --max-time 5 "$url")
        if [[ $ip =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            echo "$ip"
            return
        fi
    done
    echo "Failed to get public IP" >&2
    return 1
}

PUBLIC_IP=$(get_public_ip)
echo "Server public IP: $PUBLIC_IP"

# 1. Prompts with defaults
read -p "1/4 - Domain (e.g., mydomain.com, without www.), blank for no domain []: " DOMAIN
DOMAIN=${DOMAIN:-yourdomain_dot_com}

if [ "$DOMAIN" != "yourdomain_dot_com" ]; then
  read -p "2/4 - CertBot: fake or real (type real) []: " CERT
else
  echo "2/4 - No Domain, skipping"
fi
CERT=${CERT:-fake}
echo "cert is: $CERT"

read -p "3/4 - RestAPI (Hapi) Port [3003]: " PORT
PORT=${PORT:-3003}

read -p "4/4 - Database, Folder and User name [ntt]: " NAME
NAME=${NAME:-ntt}

# 2. Add User
if ! id "$NAME" &>/dev/null; then
    sudo adduser "$NAME" --system --group --no-create-home --disabled-password
    sudo usermod -s /bin/bash "$NAME"

    GEN_PASS=$(openssl rand -base64 48 | tr -dc 'A-Za-z0-9!@#$%^&*()' | head -c32)
    echo "$NAME:$GEN_PASS" | sudo chpasswd
    echo "Generated password for user: $NAME: $GEN_PASS"
else
    GEN_PASS="(user already exists - password not changed)"
fi

# 3. System update
sudo apt update && sudo apt upgrade -y
sudo apt install -y gnupg curl

# 4. MongoDB
curl -fsSL https://www.mongodb.org/static/pgp/server-8.0.asc | sudo gpg -o /usr/share/keyrings/mongodb-server-8.0.gpg --dearmor
echo "deb [ arch=amd64,arm64 signed-by=/usr/share/keyrings/mongodb-server-8.0.gpg ] https://repo.mongodb.org/apt/debian bookworm/mongodb-org/8.0 main" | sudo tee /etc/apt/sources.list.d/mongodb-org-8.0.list
sudo apt-get update -y
sudo apt install -y mongodb-org

# 5. Hardening
sudo mkdir -p /var/lib/mongodb /var/log/mongodb
sudo chown -R mongodb:mongodb /var/lib/mongodb /var/log/mongodb
sudo sed -i 's/bindIp: .*/bindIp: 127.0.0.1/' /etc/mongod.conf

sudo bash -c 'cat > /etc/security/limits.d/mongodb.conf <<EOF
mongodb soft nofile 64000
mongodb hard nofile 64000
mongodb soft nproc 64000
mongodb hard nproc 64000
EOF'

echo never | sudo tee /sys/kernel/mm/transparent_hugepage/enabled
echo never | sudo tee /sys/kernel/mm/transparent_hugepage/defrag

sudo systemctl enable mongod
sudo systemctl start mongod

# Wait for mongod to be ready
echo "Waiting for mongod to be ready..."
for i in {1..30}; do
  if mongosh --quiet --eval "db.runCommand({ ping: 1 })" &>/dev/null; then
    echo "mongod is ready"
    break
  fi
  sleep 1
done

# 5b. Tools
sudo apt install -y ufw nginx
if [ "$DOMAIN" != "yourdomain_dot_com" ]; then
  sudo apt install -y ca-certificates certbot python3-certbot-nginx tmux
fi

# 6. Node.js + PM2
curl -fsSL https://deb.nodesource.com/setup_24.x | sudo -E bash -
sudo apt install -y nodejs
npm install -g pm2
pm2 update

# 7. Secrets & MongoDB Admin - robust + idempotent
DIDCREATEADMIN=n

if ! grep -q "^  authorization: enabled" /etc/mongod.conf; then
  echo "First run: Generating secrets and creating admin user..."

  ADMIN_PASS=$(head /dev/urandom | tr -dc A-Za-z0-9 | head -c 64)
  APP_PASS=$(head /dev/urandom | tr -dc A-Za-z0-9 | head -c 64)
  JWT_SECRET=$(head /dev/urandom | tr -dc A-Za-z0-9 | head -c 128)

  # Enable authorization in config
  sudo sed -i '/#security:/a\security:\n  authorization: enabled' /etc/mongod.conf

  # Create admin user (safe)
  echo "Creating admin user..."
  if ! mongosh admin --quiet --eval "
    if (db.getUser('admin') == null) {
      db.createUser({
        user: 'admin',
        pwd: '$ADMIN_PASS',
        roles: [ { role: 'root', db: 'admin' } ]
      });
      print('Admin user created successfully');
    } else {
      print('Admin user already exists – skipping');
    }
  "; then
    echo "ERROR: Failed to create admin user"
    sudo systemctl status mongod --no-pager || true
    sudo journalctl -u mongod -n 40 --no-pager || true
    exit 1
  fi

  # Restart so authorization takes effect
  sudo systemctl restart mongod

  # Wait for authenticated connection
  echo "Waiting for mongod with auth..."
  for i in {1..30}; do
    if mongosh -u admin -p "$ADMIN_PASS" --authenticationDatabase admin --quiet --eval "db.runCommand({ ping: 1 })" &>/dev/null; then
      echo "mongod with authentication is ready"
      break
    fi
    sleep 1
  done

  DIDCREATEADMIN=y
else
  echo "Auth already enabled – skipping user creation."
fi

# 8. Project setup
APP_DIR="/var/www/$NAME"
sudo mkdir -p "$APP_DIR"
sudo chown -R root:root /var/www
sudo chown -R "$NAME:www-data" "$APP_DIR"
sudo chmod -R 755 "$APP_DIR"
cd "$APP_DIR"

IMAGES_DIR="/srv/images"
sudo mkdir -p "$IMAGES_DIR"
sudo chown -R "$NAME:www-data" "$IMAGES_DIR"
sudo chmod -R 755 "$IMAGES_DIR"

VIDEOS_DIR="/srv/videos"
sudo mkdir -p "$VIDEOS_DIR"
sudo chown -R "$NAME:www-data" "$VIDEOS_DIR"
sudo chmod -R 755 "$VIDEOS_DIR"

HSL_DIR="/srv/hsl"
sudo mkdir -p "$HSL_DIR"
sudo chown -R "$NAME:www-data" "$HSL_DIR"
sudo chmod -R 755 "$HSL_DIR"

sudo mkdir -p "$APP_DIR/public" "$APP_DIR/logs"
sudo chown -R "$NAME:www-data" "$APP_DIR/public" "$APP_DIR/logs"
sudo chmod -R 755 "$APP_DIR/public" "$APP_DIR/logs"

# 9. Save secrets to .env (only when we just generated them)
if [ "$DIDCREATEADMIN" = "y" ] || [ ! -f .env ]; then
  cat > .env <<EOF
DOMAIN=$DOMAIN
HOST=127.0.0.1
PORT=$PORT
UPLOADS_PATH=$IMAGES_DIR
IMAGES_PATH=$IMAGES_DIR
VIDEOS_PATH=$VIDEOS_DIR
HSL_PATH=$HSL_DIR
NAMEUSERFOLDER=$NAME
NODE_ENV=production
# MongoDB
MONGODB_APP="mongodb://app:$APP_PASS@127.0.0.1:27017/$NAME?authSource=$NAME"
# MONGODB_ADMIN="mongodb://admin:$ADMIN_PASS@127.0.0.1:27017/admin?authSource=admin"
# Jwt
JWT_SECRET=$JWT_SECRET
# Hetzner
# NODEMAILER_HOST=mail.your-server.de
# NODEMAILER_PORT=465
# NODEMAILER_USER=do_not_reply@your-server.de
# NODEMAILER_PASS=please_Make_A_Good_Password
# Stripe
# STRIPE_SECRET_KEY=sk_test_...
# STRIPE_WEBHOOK_SECRET=whsec_...
EOF
  chmod 600 .env
  sudo chown "$NAME:www-data" "$APP_DIR/.env"
  echo ".env written with new secrets"
else
  echo ".env already exists – not overwriting secrets"
fi

npm init -y > /dev/null 2>&1
npm install @hapi/hapi @hapi/boom @hapi/joi @hapi/jwt @hapi/cookie @hapi/inert sharp ffmpeg mongoose bcryptjs dotenv stripe node-fetch@2 nodemailer uuid > /dev/null 2>&1
npm audit fix || true

# 10. Nginx config
sudo bash -c "cat > /etc/nginx/sites-available/$NAME <<'EOF'
server {
    listen 80;
    listen [::]:80;

    server_name _;
    
    gzip on;
    gzip_vary on;
    gzip_comp_level 7;
    gzip_min_length 256;
    gzip_proxied any;
    gzip_http_version 1.1;

    gzip_types
        text/plain
        text/css
        text/javascript
        application/javascript
        application/json
        application/wasm
        application/xml
        text/xml
        image/svg+xml;

    gzip_static on;

    brotli on;
    brotli_comp_level 7;
    brotli_types 
        text/plain 
        text/css 
        text/javascript 
        application/javascript 
        application/json 
        application/wasm 
        image/svg+xml 
        application/xml;

    brotli_static on;

    client_max_body_size 50M;

    root /var/www/$NAME/public;
    index index.html;

    # Index & Flutter file, never cached
    location ~* ^/(flutter_bootstrap\.js|index\.html)$ {
        expires -1;
        add_header Cache-Control \"no-cache, no-store, must-revalidate\" always;
        add_header Pragma \"no-cache\" always;
        add_header Expires \"0\" always;
    }

    # WASM
    location ~* \.(mjs|wasm)$ {
        expires 1y;
        add_header Cache-Control \"public, immutable\" always;
        add_header Vary \"Accept-Encoding\" always;
    }

    location ~* ^/images/(.+)\.(jpg|jpeg|png|gif)$ {
        root /srv;
        expires 27d;
        add_header Vary \"Accept\" always;
        add_header Access-Control-Allow-Origin \"*\" always;
        add_header Cache-Control \"public, max-age=2332800\" always;
        access_log off;

        set \$base \$1;
        try_files /images/\$base\$webp_suffix \$uri =404;
    }

    location /hls/ {
        root /srv;

        types {
            application/vnd.apple.mpegurl m3u8;
            video/mp2t ts;
        }

        add_header Cache-Control no-cache;
        add_header Access-Control-Allow-Origin \"*\";
    }

    location /videos/ {
        root /srv;
        mp4;
        mp4_buffer_size       1m;
        mp4_max_buffer_size   5m;
    }

    # Long cache for hashed/immutable assets
    location ~* \.(js|css|wasm|png|jpg|jpeg|gif|ico|svg|webp|woff2?|ttf|eot|otf)$ {
        expires 1y;
        add_header Cache-Control \"public, immutable\" always;
        access_log off;
    }

    error_page 404 = @empty404;

    location @empty404 {
        return 404;
    }

    location /api/ {
        rewrite ^/api/(.*) /\$1 break;
        proxy_pass http://127.0.0.1:$PORT;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \"upgrade\";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_cookie_path / /api/;
        proxy_request_buffering off;
        
        client_body_timeout 300s;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }

    location / {
        try_files \$uri \$uri/ /index.html;
    }

    location ~ /\.env { deny all; }
    location ~ /\.ht { deny all; }
}
EOF"

# Add webp map if not already present
if ! grep -q 'webp_suffix' /etc/nginx/nginx.conf; then
  sudo sed -i '/^http {/a \
    map $http_accept $webp_suffix {\
        default   "";\
        "~*webp"  ".webp";\
    }
' /etc/nginx/nginx.conf
fi

sudo ln -sf /etc/nginx/sites-available/$NAME /etc/nginx/sites-enabled/
sudo rm -f /etc/nginx/sites-enabled/default
sudo rm -f /etc/nginx/sites-available/default

# Move default page if it exists
if [ -f /var/www/html/index.nginx-debian.html ]; then
  sudo mv /var/www/html/index.nginx-debian.html "$APP_DIR/public/index.html"
fi
sudo rm -rf /var/www/html

sudo nginx -t && sudo systemctl restart nginx
sudo systemctl enable nginx

# 11. Firewall
sudo ufw disable
sudo ufw allow OpenSSH
sudo ufw allow 'Nginx Full'
sudo ufw --force enable

# 12. SSL
if [ "$DOMAIN" != "yourdomain_dot_com" ]; then
  sudo sed -i "s/server_name _;/server_name $DOMAIN www.$DOMAIN;/" /etc/nginx/sites-available/$NAME
  sudo nginx -t && sudo systemctl reload nginx

  if [ "$CERT" = "real" ]; then
    sudo certbot --nginx -d "$DOMAIN" -d "www.$DOMAIN" \
        --non-interactive \
        --agree-tos \
        --no-eff-email \
        -m "admin@$DOMAIN"
  else
    sudo certbot --nginx --test-cert -d "$DOMAIN" -d "www.$DOMAIN" \
        --non-interactive \
        --agree-tos \
        --no-eff-email \
        -m "admin@$DOMAIN"
  fi

  # Extra hardening headers
  sudo sed -i '/listen 443/a\    add_header Strict-Transport-Security "max-age=62772772; includeSubDomains; preload" always;' /etc/nginx/sites-available/$NAME
  sudo sed -i '/listen 443/a\    ssl_session_cache shared:SSL:11M;' /etc/nginx/sites-available/$NAME
else
  # Self-signed for IP access
  if [[ $PUBLIC_IP =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      sudo openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
          -keyout /etc/ssl/private/$NAME-selfsigned.key \
          -out /etc/ssl/certs/$NAME-selfsigned.crt \
          -subj "/CN=$PUBLIC_IP" \
          -addext "subjectAltName = IP:$PUBLIC_IP,DNS:localhost,IP:127.0.0.1"

      sudo sed -i \
        -e 's/listen 80;/listen 443 ssl;/' \
        -e 's/listen \[::\]:80;/listen \[::\]:443 ssl;/' \
        -e "/server_name _;/a\    ssl_certificate /etc/ssl/certs/$NAME-selfsigned.crt;\n    ssl_certificate_key /etc/ssl/private/$NAME-selfsigned.key;" \
        /etc/nginx/sites-available/$NAME

      sudo bash -c "cat >> /etc/nginx/sites-available/$NAME <<'EOF'

server {
    listen 80;
    listen [::]:80;
    server_name _;
    return 301 https://\$host\$request_uri;
}
EOF"
  else
      echo "Could not determine public IP — skipping self-signed cert"
  fi
fi

sudo nginx -t && sudo systemctl reload nginx

# 13. Cleanup
sudo apt purge -y cups* exim4* postfix* vim-tiny net-tools bluetooth modemmanager avahi-daemon telnet ftp nis ypbind rpcbind x11-common 2>/dev/null || true
sudo apt autoremove -y
sudo apt autoclean
sudo systemctl disable --now cups bluetooth avahi-daemon 2>/dev/null || true

# 14. Create MongoDB app user (only on first run)
if [ "$DIDCREATEADMIN" = "y" ]; then
  echo "Creating application database user..."
  mongosh -u admin -p "$ADMIN_PASS" --authenticationDatabase admin --quiet --eval "
    db = db.getSiblingDB('$NAME');
    if (db.getUser('app') == null) {
      db.createUser({
        user: 'app',
        pwd: '$APP_PASS',
        roles: [ 'readWrite' ]
      });
      print('App user created');
    } else {
      print('App user already exists');
    }
  "
fi

# 15. Format and mount XFS volumes (optional - still TODO)
if [ -b /dev/sdb ] || [ -b /dev/sdc ]; then
  if [ -b /dev/sdb ]; then
      echo "Setting up XFS for MongoDB on /dev/sdb..."
      sudo mkfs.xfs -f /dev/sdb
      sudo mkdir -p /mongodb-data
      sudo mount /dev/sdb /mongodb-data
      UUID_MONGO=$(sudo blkid -s UUID -o value /dev/sdb)
      echo "UUID=$UUID_MONGO /mongodb-data xfs defaults,noatime 0 2" | sudo tee -a /etc/fstab
      sudo rsync -av /var/lib/mongodb/ /mongodb-data/
      sudo systemctl stop mongod
      sudo mv /var/lib/mongodb /var/lib/mongodb.bak
      sudo ln -s /mongodb-data /var/lib/mongodb
      sudo chown -R mongodb:mongodb /mongodb-data
      sudo systemctl start mongod
  fi

  if [ -b /dev/sdc ]; then
      echo "Setting up XFS for images on /dev/sdc..."
      sudo mkfs.xfs -f /dev/sdc
      sudo mount /dev/sdc /srv/images
      UUID_IMAGES=$(sudo blkid -s UUID -o value /dev/sdc)
      echo "UUID=$UUID_IMAGES /srv/images xfs defaults,noatime 0 2" | sudo tee -a /etc/fstab
      sudo chown -R "$NAME:www-data" /srv/images
      sudo chmod -R 755 /srv/images
  fi

  sudo mount -a
fi

sudo chown -R "$NAME:www-data" "$APP_DIR"
sudo chmod -R 755 "$APP_DIR"
chmod 600 .env 2>/dev/null || true

# 16. Final
echo "=============================================================="
echo "COMPLETE!"
echo ""
if [ "$DIDCREATEADMIN" = "y" ]; then
  echo "MongoDB Admin: $ADMIN_PASS"
  echo "MongoDB App:   $APP_PASS"
  echo "JWT Secret:    $JWT_SECRET"
else
  echo "Secrets were already present (see existing .env)"
fi
echo ""
echo "WWW Folder:    $APP_DIR"
echo "Image Folder:  $IMAGES_DIR"
echo "Video Folder:  $VIDEOS_DIR"
echo "HSL Folder:    $HSL_DIR"
echo "username:      $NAME"
echo "SFTP password: $GEN_PASS"
if [ "$DOMAIN" != "yourdomain_dot_com" ]; then
  echo "SSL email:     admin@$DOMAIN  (Certbot $CERT)"
fi
echo ""
echo "Next: add server.js + ecosystem.config.js (or pm2 start)"
echo "=============================================================="
