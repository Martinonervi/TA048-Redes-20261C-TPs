# Redes (TA048, FIUBA)

Los dos trabajos prácticos de la materia Redes de la Facultad de Ingeniería de la UBA, 1.er cuatrimestre de 2026.

| Carpeta | Trabajo | Tecnologías |
|---|---|---|
| [`tp1-transferencia-udp`](tp1-transferencia-udp) | Transferencia confiable de archivos sobre UDP | Python, sockets UDP, Mininet |
| [`tp2-nat-sdn`](tp2-nat-sdn) | NAT con traducción de puertos sobre SDN | Python, POX, OpenFlow, Mininet |

## TP1: transferencia confiable de archivos sobre UDP

Una aplicación cliente-servidor para subir y bajar archivos sobre UDP, que no garantiza ni la entrega ni el orden. La confiabilidad la agrega una capa propia con handshake, números de secuencia, ACKs y retransmisiones, en dos variantes: **Stop & Wait** y **Go-Back-N**. El servidor atiende a varios clientes en paralelo.

Las mediciones con y sin pérdida de paquetes están en el [informe](tp1-transferencia-udp/informe.pdf). Para correrlo, ver el [README del TP1](tp1-transferencia-udp/README.md).

## TP2: NAT/PAT con SDN

Un controlador POX que convierte un switch OpenFlow en un NAT saliente: varios hosts de una red privada salen a la red pública con una sola IP. Resuelve ARP de forma dinámica, le asigna un puerto público a cada conexión e instala las reglas para que el switch traduzca sin pasar por el controlador.

El código está en [`protorouter.py`](tp2-nat-sdn/protorouter.py) y la topología en [`topo.py`](tp2-nat-sdn/topo.py). Para correrlo, ver el [README del TP2](tp2-nat-sdn/README.md).

## Equipo

Martino Nervi, Lucca Margiotta, Felipe Fialayre e Ignacio Politti.
