# Plan de remediacion

## Resumen

El ciclo de laboratorio detecto vulnerabilidades de paquetes en una imagen `nginx` antigua y configuraciones debiles de servicios. La priorizacion combina severidad, CVSS y disponibilidad de version corregida.

## Prioridad 1

- `CVE-2022-0778` en `openssl`.
- Accion: actualizar imagen base o paquete a version corregida.
- Verificacion: re-escanear con Trivy y confirmar ausencia del CVE.

## Prioridad 2

- SSH con algoritmos MAC debiles.
- Accion: actualizar `sshd_config`, remover algoritmos debiles y reiniciar servicio.
- Verificacion: re-escanear con OpenVAS/Nmap scripts autorizados.

## Prioridad 3

- Headers HTTP ausentes.
- Accion: agregar headers de seguridad en reverse proxy.
- Verificacion: revisar respuesta HTTP y repetir escaneo.

## Criterio de cierre

Un hallazgo se cierra cuando existe evidencia de re-escaneo, version/configuracion corregida y aprobacion del responsable del activo.
