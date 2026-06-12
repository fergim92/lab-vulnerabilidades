# Lab de analisis de vulnerabilidades

Laboratorio defensivo para practicar gestion de vulnerabilidades con Trivy y OpenVAS/Greenbone: escaneo, priorizacion por severidad/CVSS, plan de remediacion y verificacion posterior.

## Flujo de trabajo

1. Levantar o seleccionar un target de laboratorio.
2. Escanear imagenes/contenedores con Trivy.
3. Escanear servicios con OpenVAS/Greenbone.
4. Normalizar resultados y priorizar.
5. Remediar versiones/configuraciones.
6. Re-escanear y documentar cierre.

## Uso del priorizador

```bash
python scripts/vuln_prioritizer.py --trivy data/trivy-sample.json --openvas data/openvas-sample.csv --format md
python scripts/vuln_prioritizer.py --trivy data/trivy-sample.json --format json
```

## Validacion local

```bash
python -m unittest discover -s tests
```

## Estructura

- `scripts/vuln_prioritizer.py`: parser y priorizador de hallazgos.
- `data/`: reportes sinteticos de Trivy y OpenVAS.
- `targets/`: definicion de targets vulnerables/remediados para practica.
- `reports/`: plan de remediacion de ejemplo.
- `docs/`: metodologia y checklist.

## Seguridad

Los reportes son sinteticos y las imagenes estan pensadas para entorno local aislado. No ejecutar contra activos de terceros sin autorizacion.
