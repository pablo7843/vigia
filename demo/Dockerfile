FROM rust:1-slim-trixie AS compilar
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/src/target \
    cargo build --release --locked && cp target/release/vigia /vigia

FROM debian:trixie-slim AS vigia
RUN apt-get update && apt-get install -y --no-install-recommends socat && rm -rf /var/lib/apt/lists/*
COPY --from=compilar /vigia /usr/local/bin/
USER nobody
# Vigía solo escucha en 127.0.0.1; socat lo saca del contenedor, y compose lo deja solo en tu equipo
CMD ["sh", "-c", "socat TCP-LISTEN:8080,fork,reuseaddr TCP:127.0.0.1:8081 & exec vigia watch --web 8081 --db /tmp/vigia.db /logs/access.log /logs/auth.log"]

# La clave de marta se crea al construir: ni está en el repositorio ni sirve fuera de la demo
FROM debian:trixie-slim AS visitas
RUN apt-get update && apt-get install -y --no-install-recommends curl openssh-client sshpass && rm -rf /var/lib/apt/lists/*
RUN ssh-keygen -q -t ed25519 -N '' -f /clave
COPY demo/visitas.sh /
ENTRYPOINT ["sh", "/visitas.sh"]

# Un servidor corriente de Debian con dos fallos: un buscador que se traga todo y la clave de admin
FROM debian:trixie-slim AS servidor
RUN apt-get update && apt-get install -y --no-install-recommends nginx-light openssh-server rsyslog && rm -rf /var/lib/apt/lists/* \
    && useradd -m marta && useradd -m admin && echo 'admin:123456' | chpasswd && mkdir -p /run/sshd /home/marta/.ssh
COPY --from=visitas /clave.pub /home/marta/.ssh/authorized_keys
COPY demo/servidor/nginx.conf /etc/nginx/sites-enabled/default
COPY demo/servidor/rsyslog.conf /etc/rsyslog.conf
COPY demo/servidor/sshd.conf /etc/ssh/sshd_config.d/demo.conf
COPY demo/servidor/arranque.sh /
CMD ["sh", "/arranque.sh"]
