# AI-Powered Network Anomaly Detector 🛡️

## Descripción del Proyecto
Herramienta de auditoría de red diseñada para detectar comportamientos automatizados (bots, malware beaconing, C2 communication) mediante el análisis de tráfico DNS. 

Ante las restricciones de hardware en la interceptación física de paquetes (Raw Sockets), este proyecto implementa un generador de tráfico realista y un pipeline de Machine Learning nativo para perfilar dispositivos en la red.

## Arquitectura y Tecnologías
* **Ingesta de Datos:** Script en Python para simular y registrar peticiones DNS (normales vs. ráfagas automatizadas).
* **Almacenamiento:** Base de datos `SQLite` con escritura optimizada.
* **Procesamiento:** `Pandas` para la extracción de características temporales (frecuencia, ritmo promedio, varianza).
* **Machine Learning:** Algoritmo `IsolationForest` (`Scikit-Learn`) para la detección de anomalías sin supervisión.

## Valor de Negocio
Demuestra la capacidad de perfilar matemáticamente el comportamiento de los nodos de una red, identificando amenazas persistentes avanzadas (APT) que intentan exfiltrar datos o comunicarse con servidores de comando bajo el radar del tráfico normal.

## Uso Rápido
1. Clonar el repositorio.
2. Instalar dependencias: `pip install -r requirements.txt`
3. Ejecutar el simulador y motor de IA: `python3 simulador_ia.py`
