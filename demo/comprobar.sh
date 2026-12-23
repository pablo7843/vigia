# Espera a que el panel cuente el ataque entero. Con la demo en marcha: sh demo/comprobar.sh
for _ in $(seq 60); do
    pagina=$(curl -s http://localhost:8080/)
    case $pagina in *"Sí, han entrado."*) break ;; esac
    sleep 3
done
# La portada resume un paso por IP; el resto está en las fichas
for ficha in $(echo "$pagina" | grep -o '/incidente/[0-9]*'); do
    pagina="$pagina $(curl -s "http://localhost:8080$ficha")"
done
fallo=0
for texto in "203.0.113.99 atacó SSH y entró como «admin»" "UNION+SELECT" "Búsqueda de archivos con secretos" "<b>marta</b> desde"; do
    case $pagina in *"$texto"*) echo "bien: $texto" ;; *) echo "FALTA: $texto"; fallo=1 ;; esac
done
exit $fallo
