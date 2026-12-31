# Shared by dev.conf and prod.conf, inside the server block.
# Do not use add_header inside a location: it would drop the server's security headers.

# Docker's DNS, so that recreated containers are found without restarting Nginx.
resolver 127.0.0.11 valid=10s;
set $backend http://backend:8000;
set $frontend http://frontend:3000;

server_tokens off;
access_log /var/log/nginx/access.log without_query;
client_max_body_size 1m;
limit_req_status 429;

proxy_http_version 1.1;
proxy_set_header Host $http_host;
proxy_set_header X-Forwarded-Proto $scheme;
# Replaces whatever the client sent, so audit records cannot be spoofed.
proxy_set_header X-Forwarded-For $remote_addr;
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection $connection_upgrade;

location /api/v1/auth/ {
  limit_req zone=auth burst=20 nodelay;
  proxy_pass $backend;
}

location /api/ {
  limit_req zone=api burst=60 nodelay;
  proxy_pass $backend;
}

location / {
  proxy_pass $frontend;
}
