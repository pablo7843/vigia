[English](README.md) · **Español**

# Vigía

Lee los logs de nginx y SSH de tu servidor y responde a una pregunta: **¿me han entrado?**

![El panel de Vigía durante un ataque: la noche está en calma, sale humo cuando hay algo que revisar y hay un incendio cuando alguien entra por SSH](demo/demo.webp)

En lugar de una alerta por cada línea sospechosa, junta lo que hizo cada IP y le pone un veredicto:

| Veredicto | Qué significa |
|---|---|
| **Acceso conseguido** | Atacó SSH y después entró |
| **Por revisar** | El servidor contestó con un 2xx a un ataque web, o hubo un acceso SSH desde una IP que había atacado la web |
| **Solo intentos** | Atacó, sin señales de que funcionara |

```
¿Me han entrado? Sí: alguien que atacaba SSH consiguió entrar.
1 con acceso · 2 por revisar · 6 solo intentos

ACCESO CONSEGUIDO  198.51.100.7
  23/12 10:20:12  Fuerza bruta SSH [T1110]
  23/12 10:21:00  ENTRÓ por SSH como «root» (password)
  6 contraseñas falladas; usuarios: root, admin, test

POR REVISAR  203.0.113.9
  23/12 10:00:01  Búsqueda de archivos con secretos [T1552.001]
                  respondió 200 a /.env
```

También lista los demás accesos SSH, para que compruebes que los reconoces.

## Verlo en marcha

Con [Docker](https://www.docker.com), sin instalar nada más:

```
docker compose -f demo/compose.yml up --build
```

Abre `http://localhost:8080` y espera un minuto. La primera vez tarda más, porque compila Vigía.

La demo levanta un servidor Debian con nginx y SSH, y cuatro visitas que pasan por él:

| Quién | Qué hace | Qué dice Vigía |
|---|---|---|
| `marta` | Entra con su clave y navega | Nada: solo sale en «Otros accesos SSH» |
| `escaner` | Prueba 43 rutas que no existen | Solo intentos |
| `curioso` | Ataca un buscador que contesta 200 a todo | Por revisar: sale humo |
| `intruso` | Adivina la contraseña de `admin` y entra | Acceso conseguido: hay fuego |

Los ataques van por una red de Docker sin salida: no llegan a internet ni a tu equipo. Los logs son los que escriben nginx y sshd de verdad, no ejemplos. Para borrarlo todo: `docker compose -f demo/compose.yml down -v --rmi local`.

## Instalar

Hace falta [Rust](https://rustup.rs) 1.97.1 o posterior.

```
cargo install --path .
```

## Ver qué ha pasado

```
vigia scan /var/log/nginx/access.log /var/log/auth.log
```

Reconoce solo el tipo de cada archivo: formato `combined` de nginx o Apache, y `auth.log`, `secure` o la salida de `journalctl -u ssh`. Con `--all` no recorta las listas.

Para probarlo sin servidor: `vigia scan tests/data/access.log tests/data/auth.log`.

Si no puede leer un archivo o no lo reconoce, termina con un error en vez de decir que todo va bien.

## Vigilar

```
vigia watch --db vigia.db /var/log/nginx/access.log /var/log/auth.log
```

Sigue los logs mientras crecen, guarda cada incidente en SQLite y avisa cuando uno pasa a «por revisar» o «acceso conseguido». Los simples intentos no avisan: en un servidor público son constantes.

- **Discord:** pon la URL del webhook en la variable `VIGIA_DISCORD_WEBHOOK`. Un acceso conseguido se avisa al momento; el resto, como mucho una vez por minuto y agrupado.
- **Reinicios:** al arrancar sigue donde estaba, aunque los logs hayan rotado una vez entre medias, y no repite avisos.
- **Datos:** borra los incidentes tras 90 días sin actividad. La base contiene IP y nombres de usuario, y solo puede leerla su dueño.

### Panel

Con `--web 8080`, `watch` abre además un panel en `http://127.0.0.1:8080`. Explica qué es Vigía, cuenta cada ataque paso a paso, en español o inglés corriente,, y enciende un farolillo por cada técnica de [MITRE ATT&CK](https://attack.mitre.org) que se ha visto. Se actualiza solo cada 10 segundos y avisa si Vigía deja de contestar.

El dibujo es una *hinomi-yagura*, la torre desde la que se vigilaban los incendios en el Japón de la época Edo. Si la noche está en calma, no hay nada que revisar; si sale humo, sí; si hay fuego, han entrado.

El panel solo lee y **no pide contraseña**, así que solo escucha en el propio servidor. Para verlo desde tu ordenador, abre un túnel SSH y entra en `http://localhost:8080`:

```
ssh -L 8080:127.0.0.1:8080 usuario@servidor
```

Cualquier usuario con sesión en el servidor puede abrirlo.

### Idioma

La terminal y los avisos de Discord usan el idioma del sistema (`LC_ALL`, `LC_MESSAGES` o `LANG`): español si es español o no está definido, e inglés con cualquier otro. `--lang en` o `--lang es` lo cambia. El panel sigue al navegador y tiene un enlace para cambiar.

### Como servicio

Como servicio de systemd, en `/etc/systemd/system/vigia.service`:

```ini
[Unit]
Description=Vigía
After=network-online.target

[Service]
ExecStart=/usr/local/bin/vigia watch --db /var/lib/vigia/vigia.db --web 8080 /var/log/nginx/access.log /var/log/auth.log
# VIGIA_DISCORD_WEBHOOK=https://discord.com/api/webhooks/...  (con permisos 600)
EnvironmentFile=/etc/vigia.env
DynamicUser=yes
SupplementaryGroups=adm
StateDirectory=vigia
ProtectSystem=strict
ProtectHome=yes
NoNewPrivileges=yes
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
```

Debian 12 y posteriores no crean `auth.log` de serie: instala `rsyslog`.

## Cómo funciona

1. `src/logs.rs` convierte cada línea en un evento con los campos de [Sigma](https://sigmahq.io), el formato abierto de reglas de detección.
2. `src/detect.rs` lo pasa por las reglas con [RSigma](https://github.com/timescale/rsigma) y junta los resultados por IP.
3. `src/report.rs` escribe el informe.
4. `src/watch.rs` repite lo anterior cada segundo; `src/source.rs` sigue los archivos y `src/store.rs` guarda el estado.
5. `src/web.rs` sirve el panel, con los estilos y el dibujo de `assets/` dentro del programa.
6. `src/lang.rs` elige el idioma.

Los archivos se leen a la vez y por orden de hora, sin cargarlos en memoria. Las direcciones IPv6 se agrupan por /64, porque un atacante puede cambiar de dirección dentro de su bloque.

El atacante escribe parte de los logs, así que Vigía no se fía de ellos: un nombre de usuario como `root from 1.1.1.1 port 22` no sirve para culpar a otra IP, y los códigos de terminal no llegan a la pantalla. En Discord, el texto va en un bloque de código y no puede mencionar a nadie. En el panel sale siempre como texto, nunca como HTML, y el navegador tiene prohibido ejecutar nada que no sea suyo.

## Lo que no hace

- **Las reglas buscan texto, y el texto se puede disfrazar.** Un atacante que sepa lo que hace puede codificar su petición para que ninguna salte.
- **No demuestra que estés a salvo.** Solo ve lo que hay en los logs, y quien entra como root puede borrarlos.
- No relaciona IP distintas: si alguien adivina la contraseña desde una y entra desde otra, solo lo verás en la lista de accesos.
- Un 200 no prueba que el ataque funcionara; por eso dice «por revisar».
- Detrás de Cloudflare u otro proxy verás la IP del proxy, salvo que configures `real_ip` en nginx.
- Al reiniciar `watch`, las cuentas a medias empiezan de cero: una fuerza bruta en curso tarda unos intentos más en saltar.
- El panel no deja marcar un incidente como resuelto: un acceso sigue saliendo hasta que se borra, a los 90 días.
- No bloquea a nadie. Para eso están fail2ban o CrowdSec.
- No abre `.gz`: descomprímelos antes con `gunzip -k`.

## Tests

```
cargo test
```

GitHub ejecuta además la demo en cada cambio y comprueba, con `demo/comprobar.sh`, que el panel cuenta el ataque entero.

## Licencia

El código es [MIT](LICENSE). Las reglas de `rules/sigmahq/` son de [SigmaHQ](https://github.com/SigmaHQ/sigma), con licencia [DRL 1.1](rules/sigmahq/LICENSE.md); el informe, los avisos y el panel citan a sus autores. La letra de los títulos es [Dela Gothic One](https://github.com/syakuzen/DelaGothic), con licencia [OFL 1.1](assets/dela-OFL.txt).

## Autor

Hecho por **Pablo Climent**, desarrollador full-stack especializado en ciberseguridad. Más proyectos en [mi portfolio](https://pcliment.is-a.dev/es/) · [LinkedIn](https://www.linkedin.com/in/pabloclimentsanfelix) · [GitHub](https://github.com/pablo7843)
