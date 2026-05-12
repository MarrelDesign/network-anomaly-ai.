#!/usr/bin/env python3
"""
Active Hotspot Audit Tool con IA - Ethical Hacking Portfolio
- Interceptación DNS Universal (Bypass de Interfaz Oculta)
- Buffer de escritura SQLite
- IsolationForest para detección de anomalías
"""

import sqlite3
import threading
import time
import sys
import pandas as pd
from scapy.all import sniff, IP, UDP, DNS
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

# ─────────────────────────────────────────────
# CONFIGURACIÓN
# ─────────────────────────────────────────────
DB_PATH      = "hotspot_audit.db"
BUFFER_SIZE  = 20
MIN_SAMPLES  = 15
INTERFACE    = "wlo1"  # Escucha indiscriminada en todas las interfaces disponibles

# ─────────────────────────────────────────────
# 1. BASE DE DATOS CON BUFFER
# ─────────────────────────────────────────────
def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS dns_capturas (
            id            INTEGER PRIMARY KEY,
            ip_src        TEXT,
            dominio       TEXT,
            timestamp     REAL
        )
    """)
    conn.commit()
    conn.close()

write_buffer = []
buffer_lock  = threading.Lock()

def flush_buffer():
    global write_buffer
    with buffer_lock:
        if not write_buffer:
            return
        batch = write_buffer[:]
        write_buffer = []

    conn = sqlite3.connect(DB_PATH)
    conn.executemany("INSERT INTO dns_capturas (ip_src, dominio, timestamp) VALUES (?,?,?)", batch)
    conn.commit()
    conn.close()

# ─────────────────────────────────────────────
# 2. CAPTURA Y EXTRACCIÓN (DNS)
# ─────────────────────────────────────────────
def handle_packet(pkt):
    if pkt.haslayer(DNS) and pkt.getlayer(DNS).qr == 0:
        if pkt.haslayer(IP):
            ip_src = pkt[IP].src
            try:
                dominio = pkt.getlayer(DNS).qd.qname.decode('utf-8')
                now = time.time()
                
                print(f"[+] {ip_src} -> {dominio.strip('.')}")
                
                with buffer_lock:
                    write_buffer.append((ip_src, dominio, now))
                    if len(write_buffer) >= BUFFER_SIZE:
                        threading.Thread(target=flush_buffer, daemon=True).start()
            except:
                pass

# ─────────────────────────────────────────────
# 3. MODELO IA: IsolationForest
# ─────────────────────────────────────────────
def analizar_anomalias():
    conn = sqlite3.connect(DB_PATH)
    df = pd.read_sql_query("SELECT ip_src, timestamp FROM dns_capturas", conn)
    conn.close()

    if len(df) < MIN_SAMPLES:
        print(f"\n[-] Datos insuficientes para IA ({len(df)} peticiones). Mínimo: {MIN_SAMPLES}.")
        return

    df = df.sort_values(['ip_src', 'timestamp'])
    df['time_diff'] = df.groupby('ip_src')['timestamp'].diff().fillna(0)
    
    features = df.groupby("ip_src").agg(
        peticiones_totales = ("timestamp", "count"),
        ritmo_promedio = ("time_diff", "mean"),
        varianza_ritmo = ("time_diff", "std")
    ).fillna(0).reset_index()

    X = features[["peticiones_totales", "ritmo_promedio", "varianza_ritmo"]]
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    model = IsolationForest(contamination=0.1, random_state=42)
    features["anomalia"] = model.fit_predict(X_scaled)

    anomalos = features[features["anomalia"] == -1]
    
    print(f"\n{'='*50}")
    print(f"🔥 ANÁLISIS IA (IsolationForest) 🔥")
    if not anomalos.empty:
        print("[!] Comportamiento anómalo detectado (Posible automatización/Bot):")
        print(anomalos[["ip_src", "peticiones_totales", "ritmo_promedio"]].to_string(index=False))
    else:
        print("[+] Tráfico dentro de los parámetros normales.")
    print(f"{'='*50}\n")

# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────
if __name__ == "__main__":
    init_db()
    print(f"[*] Escuchando DNS en todas las interfaces ({INTERFACE})...")
    print("[*] Ctrl+C para detener y ejecutar IA\n")

    try:
        sniff(iface=INTERFACE, filter="udp port 53", prn=handle_packet, store=0)
    except Exception as e:
        print(f"\n[!] Error crítico de captura: {e}")
    except KeyboardInterrupt:
        print("\n[*] Deteniendo captura...")
        flush_buffer()
        analizar_anomalias()
