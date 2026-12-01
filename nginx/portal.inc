# Rotas do portal, incluídas pelos modos http.conf e https.conf.

root  /usr/share/nginx/html;   # SPA (pasta frontend/)
index index.html;

location / {
    try_files $uri $uri/ /index.html;
}

# Folha salarial: métodos de escrita (POST etc.) só a partir da estação do RH.
# Camada de rede, além da camada de identidade: o app também exige o papel "rh".
# GET continua liberado para todos; o app decide o que cada usuário pode ver.
location /api/holerites {
    limit_except GET {
        allow 172.20.0.20;   # cliente_rh
        deny  all;
    }
    proxy_pass http://app:8000;
    proxy_set_header Host              $host;
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
}

location /api/ {
    proxy_pass http://app:8000;
    proxy_set_header Host              $host;
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
}
