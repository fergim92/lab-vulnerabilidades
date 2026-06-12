# Workflow detectar, priorizar, remediar, re-escanear

## Detectar

- Trivy para imagenes, dependencias y filesystem.
- OpenVAS/Greenbone para servicios expuestos y configuracion.

## Priorizar

Criterios usados por `scripts/vuln_prioritizer.py`:

- CVSS cuando esta disponible.
- Severidad normalizada.
- Bonus si existe version corregida.
- Contexto de activo definido por el analista.

## Remediar

- Actualizar imagen base o paquete vulnerable.
- Cambiar configuracion insegura.
- Aplicar compensating controls si no hay parche inmediato.

## Re-escanear

El re-escaneo debe ejecutarse sobre el mismo alcance y registrar fecha, herramienta, version y evidencia.
