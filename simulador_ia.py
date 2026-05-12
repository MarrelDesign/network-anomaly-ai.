import sqlite3
import pandas as pd
import time
import random
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

DB_PATH = "hotspot_audit.db"

def inyectar_trafico_simulado():
    print("[*] Inyectando tráfico de red simulado...")
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Recrear tabla limpia
    cursor.execute("DROP TABLE IF EXISTS dns_capturas")
    cursor.execute("""
        CREATE TABLE dns_capturas (
            id INTEGER PRIMARY KEY,
            ip_src TEXT,
            dominio TEXT,
            timestamp REAL
        )
    """)
    
    ip_normal = "192.168.1.10"
    ip_bot = "192.168.1.55"
    base_time = time.time() - 3600 # Hace una hora
    datos = []

    # 1. Simular navegación humana normal (Pausas largas y variables)
    for i in range(25):
        datos.append((ip_normal, "google.com", base_time + (i * random.uniform(10, 60))))
        
    # 2. Simular ataque o bot (Peticiones ultrarrápidas y constantes)
    for i in range(40):
        datos.append((ip_bot, "malware-c2.net", base_time + (i * 0.5)))

    cursor.executemany("INSERT INTO dns_capturas (ip_src, dominio, timestamp) VALUES (?,?,?)", datos)
    conn.commit()
    conn.close()
    print("[+] Datos inyectados. Ejecutando Análisis de Inteligencia Artificial...\n")

def analizar_anomalias():
    conn = sqlite3.connect(DB_PATH)
    df = pd.read_sql_query("SELECT ip_src, timestamp FROM dns_capturas", conn)
    conn.close()

    if len(df) < 15:
        return

    # Extraer características (features)
    df = df.sort_values(['ip_src', 'timestamp'])
    df['time_diff'] = df.groupby('ip_src')['timestamp'].diff().fillna(0)
    
    features = df.groupby("ip_src").agg(
        peticiones_totales = ("timestamp", "count"),
        ritmo_promedio = ("time_diff", "mean"),
        varianza_ritmo = ("time_diff", "std")
    ).fillna(0).reset_index()

    # Preprocesamiento y Entrenamiento
    X = features[["peticiones_totales", "ritmo_promedio", "varianza_ritmo"]]
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    model = IsolationForest(contamination=0.1, random_state=42)
    features["anomalia"] = model.fit_predict(X_scaled)

    # Resultados
    anomalos = features[features["anomalia"] == -1]
    
    print("="*60)
    print("🔥 REPORTE DE INTELIGENCIA ARTIFICIAL (IsolationForest) 🔥")
    print("="*60)
    
    print("\n[PERFILADO DE DISPOSITIVOS]")
    print(features[["ip_src", "peticiones_totales", "ritmo_promedio"]].round(2).to_string(index=False))
    
    if not anomalos.empty:
        print("\n[!] ALERTA: Comportamiento anómalo detectado (Posible Bot/Automatización):")
        print(anomalos[["ip_src"]].to_string(index=False))
    print("="*60)

if __name__ == "__main__":
    inyectar_trafico_simulado()
    analizar_anomalias()
