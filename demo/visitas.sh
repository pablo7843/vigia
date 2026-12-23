# Quien pasa por el servidor de la demo. Solo sabe hablar con «servidor», en una red sin salida.
web() { curl -s -o /dev/null "$@"; }
conecta="ssh -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"

case $1 in
marta) # Trabaja en la tienda: entra con su clave y navega
    $conecta -i /clave marta@servidor true
    for _ in $(seq 30); do
        web -A 'Mozilla/5.0 (X11; Linux x86_64) Firefox/146.0' http://servidor/
        sleep 3
    done
    ;;
escaner) # Un robot que prueba rutas conocidas y no encuentra nada
    sleep 12
    for ruta in .env .git/config wp-login.php $(seq -f 'admin%g' 40); do
        web -A 'Mozilla/5.0 zgrab/0.x' "http://servidor/$ruta"
        sleep 0.2
    done
    ;;
curioso) # Ataca el buscador, que contesta 200 a todo: hay que mirarlo
    sleep 27
    for ataque in "1' UNION SELECT usuario,clave FROM clientes--" '<script>alert(1)</script>'; do
        web -G --data-urlencode "q=$ataque" http://servidor/buscar
        sleep 2
    done
    web --path-as-is http://servidor/../../../etc/passwd
    ;;
intruso) # Adivina la contraseña de admin y entra
    sleep 45
    for clave in admin password root qwerty letmein 12345 123456; do
        sshpass -p "$clave" $conecta admin@servidor true && break
        sleep 1
    done
    ;;
esac
